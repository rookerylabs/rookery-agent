// Command rookery-agent exposes ONE podman/systemd scope (its own rootless
// session, or the system manager) over a small authed HTTP API for a Rookery
// control plane to aggregate. It is deliberately single-scope: it never
// reaches into another user's session, so it needs no machined, no D-Bus
// hops, no cross-user mounts.
//
// It runs best as a bare `systemd --user` service in the target session (see
// packaging/rookery-agent.service): there it has native access to `systemctl
// --user`, the user's podman socket, and the Quadlet dir with zero mount
// gymnastics. That is the reproducible unit of deployment — one per scope.
package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	api "github.com/rookerylabs/rookery-agent-api"
)

// agentVersion is stamped into Info; overridden at build time with -ldflags.
var agentVersion = "0.1.0-dev"

func main() {
	listen := flag.String("listen", env("ROOKERY_AGENT_LISTEN", "127.0.0.1:7666"),
		"address to listen on (loopback local-only, or host:port for multi-host)")
	token := flag.String("token", env("ROOKERY_AGENT_TOKEN", ""),
		"bearer token the control plane must present; required unless --token-file is set")
	tokenFile := flag.String("token-file", env("ROOKERY_AGENT_TOKEN_FILE", ""),
		"file containing the bearer token")
	system := flag.Bool("system", envBool("ROOKERY_AGENT_SYSTEM", false),
		"serve the system (rootful) manager instead of this user's --user session")
	quadletDir := flag.String("quadlet-dir", env("ROOKERY_AGENT_QUADLET_DIR", ""),
		"Quadlet unit directory (default: ~/.config/containers/systemd, or /etc/containers/systemd with --system)")
	sock := flag.String("podman-socket", env("ROOKERY_AGENT_PODMAN_SOCKET", ""),
		"podman API socket (default: $XDG_RUNTIME_DIR/podman/podman.sock, or /run/podman/podman.sock with --system)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(agentVersion)
		return
	}

	tok := *token
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			log.Fatalf("read token file: %v", err)
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok == "" {
		log.Fatal("no token set: pass --token or --token-file (the control plane must authenticate)")
	}

	host, _ := os.Hostname()
	uname := ""
	if u, err := user.Current(); err == nil {
		uname = u.Username
	}
	scope := NewScope(*system, uname, host,
		defaultQuadletDir(*quadletDir, *system),
		defaultSocket(*sock, *system))

	srv := &server{scope: scope, token: tok}
	log.Printf("rookery-agent %s serving %s on %s", agentVersion, scopeLabel(*system, uname), *listen)
	log.Fatal((&http.Server{
		Addr:              *listen,
		Handler:           srv.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}).ListenAndServe())
}

func scopeLabel(system bool, user string) string {
	if system {
		return "scope=system"
	}
	return "scope=user:" + user
}

func defaultQuadletDir(flagVal string, system bool) string {
	if flagVal != "" {
		return flagVal
	}
	if system {
		return "/etc/containers/systemd"
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "containers", "systemd")
}

func defaultSocket(flagVal string, system bool) string {
	if flagVal != "" {
		return flagVal
	}
	if system {
		return "/run/podman/podman.sock"
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "podman", "podman.sock")
	}
	return fmt.Sprintf("/run/user/%d/podman/podman.sock", os.Getuid())
}

// ---- HTTP ------------------------------------------------------------------

type server struct {
	scope *Scope
	token string
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	// Health is unauthenticated — it proves the process is up without leaking
	// anything a token would protect.
	mux.HandleFunc("GET "+api.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET "+api.PathInfo, s.auth(s.handleInfo))
	mux.HandleFunc("GET "+api.PathUnits, s.auth(s.handleUnits))
	mux.HandleFunc("GET "+api.PathContainers, s.auth(s.handleContainers))
	mux.HandleFunc("GET "+api.PathStats, s.auth(s.handleStats))
	mux.HandleFunc("POST "+api.PathDaemonReload, s.auth(s.handleDaemonReload))
	// Per-unit sub-resources. Registered before the {action} catch-all so
	// "file"/"logs" aren't swallowed as actions.
	mux.HandleFunc("GET "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handleGetFile))
	mux.HandleFunc("PUT "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handlePutFile))
	mux.HandleFunc("DELETE "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handleDeleteFile))
	mux.HandleFunc("GET "+api.PathUnitsPrefix+"{name}/logs", s.auth(s.handleLogs))
	// POST /v1/units/{name}/{action}
	mux.HandleFunc("POST "+api.PathUnitsPrefix+"{name}/{action}", s.auth(s.handleAction))
	return mux
}

func (s *server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	data, err := s.scope.ReadFile(r.PathValue("name"))
	if err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *server) handlePutFile(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		httpErr(w, err)
		return
	}
	name := r.PathValue("name")
	if err := s.scope.WriteFile(name, data); err != nil {
		httpErr(w, err)
		return
	}
	if err := s.scope.DaemonReload(r.Context()); err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	if err := s.scope.RemoveFile(r.PathValue("name")); err != nil {
		httpErr(w, err)
		return
	}
	if err := s.scope.DaemonReload(r.Context()); err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleLogs(w http.ResponseWriter, r *http.Request) {
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	out, err := s.scope.Logs(r.Context(), r.PathValue("name"), lines, r.URL.Query().Get("since"))
	if err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(out))
}

// auth wraps a handler with constant-time bearer-token checking.
func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	want := []byte("Bearer " + s.token)
	return func(w http.ResponseWriter, r *http.Request) {
		got := []byte(r.Header.Get(api.HeaderAuth))
		if len(got) != len(want) || subtle.ConstantTimeCompare(got, want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *server) handleInfo(w http.ResponseWriter, r *http.Request) {
	info, err := s.scope.Info(r.Context())
	// Info degrades gracefully: even if the podman socket is down, return the
	// scope identity so the control plane can still show the node (with zero
	// counts) rather than dropping it.
	if err != nil {
		log.Printf("info: %v", err)
	}
	writeJSON(w, info)
}

func (s *server) handleUnits(w http.ResponseWriter, r *http.Request) {
	units, err := s.scope.Units(r.Context())
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, units)
}

func (s *server) handleContainers(w http.ResponseWriter, r *http.Request) {
	cs, err := s.scope.Containers(r.Context())
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, cs)
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.scope.Stats(r.Context())
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, st)
}

func (s *server) handleDaemonReload(w http.ResponseWriter, r *http.Request) {
	if err := s.scope.DaemonReload(r.Context()); err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	action := r.PathValue("action")
	res := api.ActionResult{Unit: name, Action: action}
	if !api.ValidAction(action) {
		res.Error = "unknown action"
		writeJSONStatus(w, http.StatusBadRequest, res)
		return
	}
	// Accept either a service name or a quadlet file name; map the latter.
	service := name
	if _, svc, ok := unitOf(name); ok {
		service = svc
	}
	if err := s.scope.Action(r.Context(), service, action); err != nil {
		res.Error = err.Error()
		writeJSONStatus(w, http.StatusBadGateway, res)
		return
	}
	res.OK = true
	writeJSON(w, res)
}

func writeJSON(w http.ResponseWriter, v any) { writeJSONStatus(w, http.StatusOK, v) }
func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, err error) {
	writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
}

// ---- exec ------------------------------------------------------------------

// run executes a command and returns stdout, folding stderr into the error so
// callers get systemctl/podman's own message.
func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), msg)
	}
	return stdout.String(), nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	switch strings.ToLower(os.Getenv(key)) {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	}
	return def
}
