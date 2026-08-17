// Command rookery-agent is a per-host agent for Rookery. Run as root, it
// serves EVERY scope on its host — the system (rootful) manager and each
// user's rootless session — over a small authed HTTP API. It reaches user
// scopes with `systemctl --user --machine user@.host` and their podman
// sockets; because it runs as root on the same host, that is all native — no
// ssh, no cross-host D-Bus. One agent = one node, covering all of a host's
// rootful and rootless containers.
//
// Run it as a root systemd service (see packaging/rookery-agent.service). Run
// as a non-root user, it falls back to serving only that user's own scope.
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
	"strconv"
	"strings"
	"time"

	api "github.com/rookerylabs/rookery-agent-api"
)

var agentVersion = "0.3.0-dev"

func main() {
	listen := flag.String("listen", env("ROOKERY_AGENT_LISTEN", "127.0.0.1:7666"),
		"address to listen on (loopback local-only, or host:port for a control plane on another host)")
	token := flag.String("token", env("ROOKERY_AGENT_TOKEN", ""),
		"bearer token the control plane must present; required unless --token-file is set")
	tokenFile := flag.String("token-file", env("ROOKERY_AGENT_TOKEN_FILE", ""),
		"file containing the bearer token")
	sysQuadlet := flag.String("system-quadlet-dir", env("ROOKERY_AGENT_SYSTEM_QUADLET_DIR", "/etc/containers/systemd"),
		"system scope's Quadlet directory")
	sysSock := flag.String("system-podman-socket", env("ROOKERY_AGENT_SYSTEM_PODMAN_SOCKET", "/run/podman/podman.sock"),
		"system scope's podman API socket")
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

	host := discoverScopes(*sysQuadlet, *sysSock)
	hostname, _ := os.Hostname()
	labels := make([]string, len(host.order))
	copy(labels, host.order)
	if os.Geteuid() != 0 {
		log.Print("WARNING: not running as root — serving only this user's scope; run as root to cover all scopes")
	}
	log.Printf("rookery-agent %s on %s serving scopes [%s] at %s",
		agentVersion, hostname, strings.Join(labels, " "), *listen)

	srv := &server{host: host, hostname: hostname, token: tok}
	log.Fatal((&http.Server{
		Addr:              *listen,
		Handler:           srv.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}).ListenAndServe())
}

// ---- HTTP ------------------------------------------------------------------

type server struct {
	host     *Host
	hostname string
	token    string
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+api.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET "+api.PathScopes, s.auth(s.handleScopes))
	mux.HandleFunc("GET "+api.PathUnits, s.auth(s.handleUnits))
	mux.HandleFunc("GET "+api.PathContainers, s.auth(s.handleContainers))
	mux.HandleFunc("GET "+api.PathStats, s.auth(s.handleStats))
	mux.HandleFunc("GET "+api.PathResources, s.auth(s.handleResources))
	mux.HandleFunc("DELETE "+api.PathResources, s.auth(s.handleDeleteResource))
	mux.HandleFunc("GET "+api.PathResources+"/inspect", s.auth(s.handleInspectResource))
	mux.HandleFunc("GET "+api.PathMetrics, s.auth(s.handleMetrics))
	mux.HandleFunc("GET "+api.PathGPUs, s.auth(s.handleGPUs))
	mux.HandleFunc("POST "+api.PathDaemonReload, s.auth(s.handleDaemonReload))
	mux.HandleFunc("GET "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handleGetFile))
	mux.HandleFunc("PUT "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handlePutFile))
	mux.HandleFunc("DELETE "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handleDeleteFile))
	mux.HandleFunc("GET "+api.PathUnitsPrefix+"{name}/logs", s.auth(s.handleLogs))
	mux.HandleFunc("POST "+api.PathUnitsPrefix+"{name}/validate", s.auth(s.handleValidate))
	mux.HandleFunc("POST "+api.PathUnitsPrefix+"{name}/{action}", s.auth(s.handleAction))
	return mux
}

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

// scope resolves ?scope=<id>, writing a 400/404 and returning nil if missing
// or unknown.
func (s *server) scope(w http.ResponseWriter, r *http.Request) *Scope {
	id := r.URL.Query().Get(api.ScopeParam)
	if id == "" {
		httpErrCode(w, http.StatusBadRequest, "missing ?scope=")
		return nil
	}
	sc := s.host.Get(id)
	if sc == nil {
		httpErrCode(w, http.StatusNotFound, "unknown scope "+id)
		return nil
	}
	return sc
}

func (s *server) handleScopes(w http.ResponseWriter, r *http.Request) {
	info := api.HostInfo{Host: s.hostname, AgentVersion: agentVersion, WireVersion: api.Version}
	for _, id := range s.host.order {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		info.Scopes = append(info.Scopes, s.host.scopes[id].Summary(ctx))
		cancel()
	}
	writeJSON(w, info)
}

func (s *server) handleUnits(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	units, err := sc.Units(r.Context())
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, units)
}

func (s *server) handleContainers(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	cs, err := sc.Containers(r.Context())
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, cs)
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	st, err := sc.Stats(r.Context())
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, st)
}

func (s *server) handleResources(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	res, err := sc.Resources(r.Context())
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, res)
}

// handleMetrics and handleGPUs are host-level (no ?scope=): one agent, one
// host, so the same numbers serve every scope the agent manages.
func (s *server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, hostMetrics())
}

func (s *server) handleGPUs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, detectGPUs(r.Context()))
}

func (s *server) handleInspectResource(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	raw, err := sc.InspectRaw(r.Context(), r.URL.Query().Get("kind"), r.URL.Query().Get("name"))
	if err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(raw)
}

func (s *server) handleDeleteResource(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	kind, name := r.URL.Query().Get("kind"), r.URL.Query().Get("name")
	if err := sc.DeleteResource(r.Context(), kind, name); err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *server) handleDaemonReload(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	if err := sc.DaemonReload(r.Context()); err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	data, err := sc.ReadFile(r.PathValue("name"))
	if err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *server) handlePutFile(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		httpErr(w, err)
		return
	}
	if err := sc.WriteFile(r.PathValue("name"), data); err != nil {
		httpErr(w, err)
		return
	}
	if err := sc.DaemonReload(r.Context()); err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	if err := sc.RemoveFile(r.PathValue("name")); err != nil {
		httpErr(w, err)
		return
	}
	if err := sc.DaemonReload(r.Context()); err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleLogs(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	out, err := sc.Logs(r.Context(), r.PathValue("name"), lines, r.URL.Query().Get("since"))
	if err != nil {
		httpErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(out))
}

func (s *server) handleValidate(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		httpErr(w, err)
		return
	}
	res, err := sc.Validate(r.Context(), r.PathValue("name"), data)
	if err != nil {
		httpErr(w, err)
		return
	}
	writeJSON(w, res)
}

func (s *server) handleAction(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	name := r.PathValue("name")
	action := r.PathValue("action")
	res := api.ActionResult{Unit: name, Action: action}
	if !api.ValidAction(action) {
		res.Error = "unknown action"
		writeJSONStatus(w, http.StatusBadRequest, res)
		return
	}
	service := name
	if _, svc, ok := unitOf(name); ok {
		service = svc
	}
	if err := sc.Action(r.Context(), service, action); err != nil {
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

func httpErr(w http.ResponseWriter, err error) { httpErrCode(w, http.StatusBadGateway, err.Error()) }
func httpErrCode(w http.ResponseWriter, code int, msg string) {
	writeJSONStatus(w, code, map[string]string{"error": msg})
}

// run executes a command and returns stdout, folding stderr into the error.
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
