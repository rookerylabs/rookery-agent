// Command rookery-agent is a per-host agent for Rookery. Run as root, it
// serves EVERY scope on its host — the system (rootful) manager and each
// user's rootless session — over a small authed HTTP/HTTPS API. It reaches user
// scopes by dropping privileges to each user to run `systemctl --user` /
// `journalctl --user` and connecting to their verified per-user podman sockets;
// because it runs as root on the same host, that is all native — no ssh, no
// machined, no cross-host D-Bus. One agent = one node, covering all of a host's
// rootful and rootless containers.
//
// Run it as a root systemd service (see packaging/rookery-agent.service). Run
// as a non-root user, it falls back to serving only that user's own scope.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	api "github.com/rookerylabs/rookery-agent-api"
)

var agentVersion = "0.5.0"

const (
	maxRequestBodyBytes = 1 << 20 // 1 MiB
	opTimeout           = 30 * time.Second
	updateTimeout       = 5 * time.Minute
	gpuTimeout          = 10 * time.Second
	shutdownTimeout     = 10 * time.Second
)

func main() {
	listen := flag.String("listen", env("ROOKERY_AGENT_LISTEN", "127.0.0.1:7666"),
		"address to listen on (loopback local-only, or host:port with TLS for a control plane on another host)")
	token := flag.String("token", env("ROOKERY_AGENT_TOKEN", ""),
		"bearer token the control plane must present; prefer --token-file or ROOKERY_AGENT_TOKEN")
	tokenFile := flag.String("token-file", env("ROOKERY_AGENT_TOKEN_FILE", ""),
		"file containing the bearer token")
	sysQuadlet := flag.String("system-quadlet-dir", env("ROOKERY_AGENT_SYSTEM_QUADLET_DIR", "/etc/containers/systemd"),
		"system scope's Quadlet directory")
	sysSock := flag.String("system-podman-socket", env("ROOKERY_AGENT_SYSTEM_PODMAN_SOCKET", "/run/podman/podman.sock"),
		"system scope's podman API socket")
	tlsCert := flag.String("tls-cert", env("ROOKERY_AGENT_TLS_CERT", ""),
		"path to TLS certificate PEM file (enables TLS 1.3)")
	tlsKey := flag.String("tls-key", env("ROOKERY_AGENT_TLS_KEY", ""),
		"path to TLS private key PEM file (enables TLS 1.3)")
	tlsClientCA := flag.String("tls-client-ca", env("ROOKERY_AGENT_TLS_CLIENT_CA", ""),
		"path to client CA certificate PEM file (enables mTLS)")
	allowInsecureHTTP := flag.Bool("allow-insecure-http", envBool("ROOKERY_AGENT_ALLOW_INSECURE_HTTP"),
		"allow plaintext HTTP on a non-loopback address (only on trusted encrypted networks like WireGuard/Tailscale)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(agentVersion)
		return
	}

	// Scrub token from process environment immediately after reading it so no
	// child process can ever inherit it.
	_ = os.Unsetenv("ROOKERY_AGENT_TOKEN")

	if flagPassed("token") {
		slog.Warn("bearer token passed via --token CLI flag (visible in process list); prefer --token-file or ROOKERY_AGENT_TOKEN")
	}

	tok := *token
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			slog.Error("read token file failed", "error", err)
			os.Exit(1)
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok == "" {
		slog.Error("no token set: pass --token-file or ROOKERY_AGENT_TOKEN (the control plane must authenticate)")
		os.Exit(1)
	}
	if len(tok) < 16 {
		slog.Warn("weak bearer token configured; recommend at least 16 characters", "length", len(tok))
	}

	tlsCfg, insecureNonLoopback, err := configureListenSecurity(*listen, *tlsCert, *tlsKey, *tlsClientCA, *allowInsecureHTTP)
	if err != nil {
		slog.Error("invalid listen/TLS configuration", "error", err)
		os.Exit(1)
	}
	if insecureNonLoopback {
		slog.Warn("SECURITY WARNING: serving plaintext HTTP on non-loopback address because --allow-insecure-http is enabled; bearer tokens are sent unencrypted unless protected by WireGuard/Tailscale",
			"listen", *listen)
	}

	host := discoverScopes(*sysQuadlet, *sysSock)
	hostname, _ := os.Hostname()
	labels := host.Labels()
	if os.Geteuid() != 0 {
		slog.Warn("not running as root — serving only this user's scope; run as root to cover all scopes")
	}
	slog.Info("starting rookery-agent",
		"version", agentVersion,
		"host", hostname,
		"scopes", labels,
		"listen", *listen,
		"tls", tlsCfg != nil,
		"mtls", tlsCfg != nil && tlsCfg.ClientAuth == tls.RequireAndVerifyClientCert,
	)

	srv := newServer(host, hostname, tok)
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.routes(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      6 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if tlsCfg != nil {
			errCh <- httpSrv.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("server exited with error", "error", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		slog.Info("shutting down rookery-agent")
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := httpSrv.Shutdown(shutCtx); err != nil {
			slog.Error("graceful shutdown failed", "error", err)
			os.Exit(1)
		}
	}
}

func flagPassed(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

// isLoopbackListen reports whether addr binds strictly to a loopback host
// (127.0.0.0/8, ::1, or localhost). Empty host (e.g. ":7666") or 0.0.0.0/::
// returns false.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// configureListenSecurity validates TLS flags and refuses plaintext HTTP on
// non-loopback addresses unless allowInsecureHTTP is explicitly true.
func configureListenSecurity(listenAddr, tlsCert, tlsKey, tlsClientCA string, allowInsecureHTTP bool) (cfg *tls.Config, insecureNonLoopback bool, err error) {
	if (tlsCert != "") != (tlsKey != "") {
		return nil, false, errors.New("--tls-cert and --tls-key must both be set")
	}
	if tlsClientCA != "" && tlsCert == "" {
		return nil, false, errors.New("--tls-client-ca requires --tls-cert and --tls-key")
	}
	if tlsCert != "" {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS13,
		}
		if tlsClientCA != "" {
			pemBytes, err := os.ReadFile(tlsClientCA)
			if err != nil {
				return nil, false, fmt.Errorf("read tls client CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, false, errors.New("parse tls client CA: no valid certificates found")
			}
			tlsCfg.ClientCAs = pool
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
		return tlsCfg, false, nil
	}
	if !isLoopbackListen(listenAddr) {
		if !allowInsecureHTTP {
			return nil, false, fmt.Errorf("refusing to listen on non-loopback address %q without TLS; configure --tls-cert/--tls-key or explicitly opt in with --allow-insecure-http", listenAddr)
		}
		return nil, true, nil
	}
	return nil, false, nil
}

// ---- HTTP ------------------------------------------------------------------

type server struct {
	host          *Host
	hostname      string
	tokenAuthHash [sha256.Size]byte
}

func newServer(host *Host, hostname, token string) *server {
	return &server{
		host:          host,
		hostname:      hostname,
		tokenAuthHash: sha256.Sum256([]byte("Bearer " + token)),
	}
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
	mux.HandleFunc("GET "+api.PathResourcesInspect, s.auth(s.handleInspectResource))
	mux.HandleFunc("GET "+api.PathMetrics, s.auth(s.handleMetrics))
	mux.HandleFunc("GET "+api.PathGPUs, s.auth(s.handleGPUs))
	mux.HandleFunc("POST "+api.PathDaemonReload, s.auth(s.handleDaemonReload))
	mux.HandleFunc("POST "+api.PathImagesPrune, s.auth(s.handlePruneImages))
	mux.HandleFunc("GET "+api.PathSecrets, s.auth(s.handleListSecrets))
	mux.HandleFunc("POST "+api.PathSecrets, s.auth(s.handleCreateSecret))
	mux.HandleFunc("DELETE "+api.PathSecrets, s.auth(s.handleDeleteSecret))
	mux.HandleFunc("GET "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handleGetFile))
	mux.HandleFunc("PUT "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handlePutFile))
	mux.HandleFunc("DELETE "+api.PathUnitsPrefix+"{name}/file", s.auth(s.handleDeleteFile))
	mux.HandleFunc("GET "+api.PathUnitsPrefix+"{name}/logs", s.auth(s.handleLogs))
	mux.HandleFunc("POST "+api.PathUnitsPrefix+"{name}/validate", s.auth(s.handleValidate))
	mux.HandleFunc("POST "+api.PathUnitsPrefix+"{name}"+api.SubUpdate, s.auth(s.handleUpdateUnit))
	mux.HandleFunc("POST "+api.PathUnitsPrefix+"{name}/{action}", s.auth(s.handleAction))
	return mux
}

func (s *server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		gotHash := sha256.Sum256([]byte(r.Header.Get(api.HeaderAuth)))
		if subtle.ConstantTimeCompare(gotHash[:], s.tokenAuthHash[:]) != 1 {
			slog.Warn("auth failed",
				"method", r.Method,
				"path", r.URL.Path,
				"remote", r.RemoteAddr,
			)
			httpErrCode(w, http.StatusUnauthorized, "unauthorized")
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
		httpErrCode(w, http.StatusNotFound, "unknown scope")
		return nil
	}
	return sc
}

func (s *server) handleScopes(w http.ResponseWriter, r *http.Request) {
	s.host.Refresh()
	info := api.HostInfo{
		Host:         s.hostname,
		AgentVersion: agentVersion,
		WireVersion:  api.Version,
		Mesh:         detectMesh(r.Context()),
	}
	for _, sc := range s.host.List() {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		info.Scopes = append(info.Scopes, sc.Summary(ctx))
		cancel()
	}
	writeJSON(w, info)
}

func (s *server) handleUnits(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	units, err := sc.Units(ctx)
	if err != nil {
		httpErr(w, r, err)
		return
	}
	writeJSON(w, units)
}

func (s *server) handleContainers(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	cs, err := sc.Containers(ctx)
	if err != nil {
		httpErr(w, r, err)
		return
	}
	writeJSON(w, cs)
}

func (s *server) handleStats(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	st, err := sc.Stats(ctx)
	if err != nil {
		httpErr(w, r, err)
		return
	}
	writeJSON(w, st)
}

func (s *server) handleResources(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	res, err := sc.Resources(ctx)
	if err != nil {
		httpErr(w, r, err)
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
	ctx, cancel := context.WithTimeout(r.Context(), gpuTimeout)
	defer cancel()
	writeJSON(w, detectGPUs(ctx))
}

func (s *server) handleInspectResource(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	raw, err := sc.InspectRaw(ctx, r.URL.Query().Get(api.KindParam), r.URL.Query().Get(api.NameParam))
	if err != nil {
		httpErr(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (s *server) handleDeleteResource(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	kind, name := r.URL.Query().Get(api.KindParam), r.URL.Query().Get(api.NameParam)
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	if err := sc.DeleteResource(ctx, kind, name); err != nil {
		slog.Info("audit", "op", "delete_resource", "scope", sc.ID, "kind", kind, "name", name, "remote", r.RemoteAddr, "ok", false)
		httpErr(w, r, err)
		return
	}
	slog.Info("audit", "op", "delete_resource", "scope", sc.ID, "kind", kind, "name", name, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, map[string]any{"ok": true})
}

func (s *server) handleDaemonReload(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	if err := sc.DaemonReload(ctx); err != nil {
		slog.Info("audit", "op", "daemon_reload", "scope", sc.ID, "remote", r.RemoteAddr, "ok", false)
		httpErr(w, r, err)
		return
	}
	slog.Info("audit", "op", "daemon_reload", "scope", sc.ID, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleGetFile(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	data, err := sc.ReadFile(r.PathValue("name"))
	if err != nil {
		httpInternalErr(w, r, err)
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
	name := r.PathValue("name")
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		slog.Info("audit", "op", "put_file", "scope", sc.ID, "unit", name, "remote", r.RemoteAddr, "ok", false)
		httpInternalErr(w, r, err)
		return
	}
	if err := sc.WriteFile(name, data); err != nil {
		slog.Info("audit", "op", "put_file", "scope", sc.ID, "unit", name, "remote", r.RemoteAddr, "ok", false)
		httpInternalErr(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	if err := sc.DaemonReload(ctx); err != nil {
		slog.Info("audit", "op", "put_file", "scope", sc.ID, "unit", name, "remote", r.RemoteAddr, "ok", false)
		httpErr(w, r, err)
		return
	}
	slog.Info("audit", "op", "put_file", "scope", sc.ID, "unit", name, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleDeleteFile(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	name := r.PathValue("name")
	if err := sc.RemoveFile(name); err != nil {
		slog.Info("audit", "op", "delete_file", "scope", sc.ID, "unit", name, "remote", r.RemoteAddr, "ok", false)
		httpInternalErr(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	if err := sc.DaemonReload(ctx); err != nil {
		slog.Info("audit", "op", "delete_file", "scope", sc.ID, "unit", name, "remote", r.RemoteAddr, "ok", false)
		httpErr(w, r, err)
		return
	}
	slog.Info("audit", "op", "delete_file", "scope", sc.ID, "unit", name, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleLogs(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	lines := 0
	if rawLines := r.URL.Query().Get(api.LinesParam); rawLines != "" {
		n, err := strconv.Atoi(rawLines)
		if err != nil || n < 0 {
			httpErrCode(w, http.StatusBadRequest, "invalid lines parameter")
			return
		}
		lines = n
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	out, err := sc.Logs(ctx, r.PathValue("name"), lines, r.URL.Query().Get(api.SinceParam))
	if err != nil {
		httpErr(w, r, err)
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
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		httpInternalErr(w, r, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	res, err := sc.Validate(ctx, r.PathValue("name"), data)
	if err != nil {
		httpErr(w, r, err)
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
	if err := validUnitName(name); err != nil {
		res.Error = err.Error()
		slog.Info("audit", "op", "unit_action", "scope", sc.ID, "unit", name, "action", action, "remote", r.RemoteAddr, "ok", false)
		writeJSONStatus(w, http.StatusBadRequest, res)
		return
	}
	if !api.ValidAction(action) {
		res.Error = "unknown action"
		slog.Info("audit", "op", "unit_action", "scope", sc.ID, "unit", name, "action", action, "remote", r.RemoteAddr, "ok", false)
		writeJSONStatus(w, http.StatusBadRequest, res)
		return
	}
	_, service, _ := unitOf(name)
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	if err := sc.Action(ctx, service, action); err != nil {
		slog.Error("unit action failed", "scope", sc.ID, "unit", name, "service", service, "action", action, "error", err)
		slog.Info("audit", "op", "unit_action", "scope", sc.ID, "unit", name, "action", action, "remote", r.RemoteAddr, "ok", false)
		res.Error = "unit action failed"
		writeJSONStatus(w, http.StatusBadGateway, res)
		return
	}
	slog.Info("audit", "op", "unit_action", "scope", sc.ID, "unit", name, "action", action, "remote", r.RemoteAddr, "ok", true)
	res.OK = true
	writeJSON(w, res)
}

func (s *server) handleUpdateUnit(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	name := r.PathValue("name")
	ctx, cancel := context.WithTimeout(r.Context(), updateTimeout)
	defer cancel()
	res, err := sc.UpdateUnit(ctx, name)
	if err != nil {
		slog.Info("audit", "op", "update_unit", "scope", sc.ID, "unit", name, "image", res.Image, "remote", r.RemoteAddr, "ok", false)
		var valErr *validationError
		if errors.As(err, &valErr) {
			res.Error = valErr.msg
			writeJSONStatus(w, http.StatusBadRequest, res)
			return
		}
		if errors.Is(err, os.ErrNotExist) {
			res.Error = "not found"
			writeJSONStatus(w, http.StatusNotFound, res)
			return
		}
		slog.Error("unit update failed", "scope", sc.ID, "unit", name, "image", res.Image, "error", err)
		if res.Image == "" {
			res.Error = "internal error"
			writeJSONStatus(w, http.StatusInternalServerError, res)
			return
		}
		if res.Error == "" {
			res.Error = "unit update failed"
		}
		writeJSONStatus(w, http.StatusBadGateway, res)
		return
	}
	slog.Info("audit", "op", "update_unit", "scope", sc.ID, "unit", name, "image", res.Image, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, res)
}

func (s *server) handlePruneImages(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	pruneAll := false
	if rawAll := r.URL.Query().Get(api.AllParam); rawAll != "" {
		b, err := strconv.ParseBool(rawAll)
		if err != nil {
			slog.Info("audit", "op", "prune_images", "scope", sc.ID, "all", rawAll, "remote", r.RemoteAddr, "ok", false)
			httpErrCode(w, http.StatusBadRequest, "invalid all parameter")
			return
		}
		pruneAll = b
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	res, err := sc.PruneImages(ctx, pruneAll)
	if err != nil {
		slog.Info("audit", "op", "prune_images", "scope", sc.ID, "all", pruneAll, "remote", r.RemoteAddr, "ok", false)
		httpErr(w, r, err)
		return
	}
	slog.Info("audit", "op", "prune_images", "scope", sc.ID, "all", pruneAll, "deleted", len(res.Deleted), "reclaimed_bytes", res.ReclaimedBytes, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, res)
}

func (s *server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	secrets, err := sc.ListSecrets(ctx)
	if err != nil {
		httpErr(w, r, err)
		return
	}
	writeJSON(w, secrets)
}

func (s *server) handleCreateSecret(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		slog.Info("audit", "op", "create_secret", "scope", sc.ID, "remote", r.RemoteAddr, "ok", false)
		httpInternalErr(w, r, err)
		return
	}
	var req api.SecretCreate
	if err := json.Unmarshal(body, &req); err != nil {
		slog.Info("audit", "op", "create_secret", "scope", sc.ID, "remote", r.RemoteAddr, "ok", false)
		httpErrCode(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	sec, err := sc.CreateSecret(ctx, req.Name, req.Value)
	if err != nil {
		slog.Info("audit", "op", "create_secret", "scope", sc.ID, "name", req.Name, "remote", r.RemoteAddr, "ok", false)
		httpErr(w, r, err)
		return
	}
	slog.Info("audit", "op", "create_secret", "scope", sc.ID, "name", req.Name, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, sec)
}

func (s *server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	sc := s.scope(w, r)
	if sc == nil {
		return
	}
	name := r.URL.Query().Get(api.NameParam)
	ctx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()
	if err := sc.DeleteSecret(ctx, name); err != nil {
		slog.Info("audit", "op", "delete_secret", "scope", sc.ID, "name", name, "remote", r.RemoteAddr, "ok", false)
		httpErr(w, r, err)
		return
	}
	slog.Info("audit", "op", "delete_secret", "scope", sc.ID, "name", name, "remote", r.RemoteAddr, "ok", true)
	writeJSON(w, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) { writeJSONStatus(w, http.StatusOK, v) }
func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, r *http.Request, err error) {
	httpErrWithDefault(w, r, err, http.StatusBadGateway, "upstream operation failed")
}

func httpInternalErr(w http.ResponseWriter, r *http.Request, err error) {
	httpErrWithDefault(w, r, err, http.StatusInternalServerError, "internal error")
}

func httpErrWithDefault(w http.ResponseWriter, r *http.Request, err error, defaultCode int, defaultMsg string) {
	var valErr *validationError
	if errors.As(err, &valErr) {
		httpErrCode(w, http.StatusBadRequest, valErr.msg)
		return
	}
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		httpErrCode(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		httpErrCode(w, http.StatusNotFound, "not found")
		return
	}
	slog.Error("request failed", "method", r.Method, "path", r.URL.Path, "error", err)
	httpErrCode(w, defaultCode, defaultMsg)
}

func httpErrCode(w http.ResponseWriter, code int, msg string) {
	writeJSONStatus(w, code, map[string]string{"error": msg})
}

// run executes a command and returns stdout, folding stderr into the error.
func run(ctx context.Context, name string, args ...string) (string, error) {
	return runWithStdin(ctx, nil, name, args...)
}

func runWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = sanitizedEnv()
	if stdin != nil {
		cmd.Stdin = stdin
	}
	stdout := &limitedBuffer{limit: maxSubprocessOutputBytes}
	stderr := &limitedBuffer{limit: maxSubprocessOutputBytes}
	cmd.Stdout, cmd.Stderr = stdout, stderr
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

func envBool(key string) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return false
	}
	b, err := strconv.ParseBool(v)
	return err == nil && b
}
