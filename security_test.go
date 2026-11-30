package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/rookerylabs/rookery-agent-api"
)

func TestValidUnitNameEdgeCases(t *testing.T) {
	valid := []string{
		"ntfy.container",
		"my-app_1@prod.container",
		"v1.2.pod",
		"net0.network",
		"vol_a.volume",
		"img-1.image",
		"bld.build",
		"stack.kube",
		"a.container",
	}
	for _, name := range valid {
		if err := validUnitName(name); err != nil {
			t.Errorf("validUnitName(%q) unexpected error: %v", name, err)
		}
	}

	invalid := []string{
		"",
		".container",
		"-lead.container",
		"--help.container",
		"foo*.container",
		"foo?.container",
		"foo[a].container",
		"foo bar.container",
		"foo\nbar.container",
		"foo\x00.container",
		"../etc.container",
		"a/b.container",
		`a\b.container`,
		"a..b.container",
		"sshd.service",
		"reboot.target",
		"notes.txt",
		strings.Repeat("a", 202) + ".container",
	}
	for _, name := range invalid {
		if err := validUnitName(name); err == nil {
			t.Errorf("validUnitName(%q) = nil, want error", name)
		}
	}
}

func TestSymlinkRejectionFileOpsAndDiscover(t *testing.T) {
	tmp := t.TempDir()
	quadDir := filepath.Join(tmp, "quadlets")
	if err := os.MkdirAll(quadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Regular unit file
	sc := &Scope{
		ID:         "alice",
		User:       "alice",
		System:     false,
		UID:        os.Getuid(),
		GID:        os.Getgid(),
		Home:       tmp,
		QuadletDir: quadDir,
	}
	if err := sc.WriteFile("good.container", []byte("[Container]\nImage=alpine\n")); err != nil {
		t.Fatalf("WriteFile valid: %v", err)
	}
	fi, err := os.Lstat(filepath.Join(quadDir, "good.container"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("WriteFile mode = %#o, want 0600", perm)
	}

	// External symlink and internal symlink
	extLink := filepath.Join(quadDir, "ext.container")
	if err := os.Symlink(outside, extLink); err != nil {
		t.Fatal(err)
	}
	intLink := filepath.Join(quadDir, "int.container")
	if err := os.Symlink("good.container", intLink); err != nil {
		t.Fatal(err)
	}

	// discover must skip both symlinks
	units, err := sc.discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(units) != 1 || units[0].Name != "good.container" {
		t.Fatalf("discover returned %+v, want only good.container", units)
	}

	// ReadFile must reject both external and internal symlinks
	for _, sym := range []string{"ext.container", "int.container"} {
		if _, err := sc.ReadFile(sym); err == nil {
			t.Errorf("ReadFile(%q) succeeded on symlink, want error", sym)
		}
	}

	// WriteFile must reject overwriting symlinks and must not touch target
	for _, sym := range []string{"ext.container", "int.container"} {
		if err := sc.WriteFile(sym, []byte("OVERWRITTEN")); err == nil {
			t.Errorf("WriteFile(%q) succeeded on symlink, want error", sym)
		}
	}
	gotOutside, _ := os.ReadFile(outside)
	if string(gotOutside) != "SECRET" {
		t.Fatalf("outside file was modified: %q", string(gotOutside))
	}

	// RemoveFile must reject symlinks
	for _, sym := range []string{"ext.container", "int.container"} {
		if err := sc.RemoveFile(sym); err == nil {
			t.Errorf("RemoveFile(%q) succeeded on symlink, want error", sym)
		}
	}

	// Regular ReadFile & RemoveFile still succeed
	data, err := sc.ReadFile("good.container")
	if err != nil || !strings.Contains(string(data), "alpine") {
		t.Fatalf("ReadFile(good.container) = %q, %v", string(data), err)
	}
	if err := sc.RemoveFile("good.container"); err != nil {
		t.Fatalf("RemoveFile(good.container): %v", err)
	}
}

func TestVerifyUserPathChain(t *testing.T) {
	uid := os.Getuid()
	gid := os.Getgid()
	home := t.TempDir()
	quadDir := filepath.Join(home, ".config", "containers", "systemd")

	// ensureUserPathChain creates clean chain
	if err := ensureUserPathChain(home, quadDir, uid, gid); err != nil {
		t.Fatalf("ensureUserPathChain: %v", err)
	}
	if err := verifyUserPathChain(home, quadDir, uid); err != nil {
		t.Fatalf("verifyUserPathChain: %v", err)
	}
	// Wrong UID rejected
	if err := verifyUserPathChain(home, quadDir, uid+1); err == nil {
		t.Errorf("verifyUserPathChain accepted wrong uid")
	}
	// Escape outside home rejected
	if err := verifyUserPathChain(home, filepath.Dir(home), uid); err == nil {
		t.Errorf("verifyUserPathChain accepted path outside home")
	}

	// Intermediate symlink rejected
	home2 := t.TempDir()
	realCfg := t.TempDir()
	if err := os.MkdirAll(filepath.Join(realCfg, "containers", "systemd"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realCfg, filepath.Join(home2, ".config")); err != nil {
		t.Fatal(err)
	}
	if err := verifyUserPathChain(home2, filepath.Join(home2, ".config", "containers", "systemd"), uid); err == nil {
		t.Errorf("verifyUserPathChain accepted symlinked .config dir")
	}
	if err := ensureUserPathChain(home2, filepath.Join(home2, ".config", "containers", "systemd"), uid, gid); err == nil {
		t.Errorf("ensureUserPathChain accepted symlinked .config dir")
	}
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ra-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestVerifyUserSocketPathAndPeerCred(t *testing.T) {
	uid := os.Getuid()
	// Use /tmp-based short path so unix socket path stays under sun_path limit.
	base := shortTempDir(t)
	runUser := filepath.Join(base, "u")
	podDir := filepath.Join(runUser, "podman")
	if err := os.MkdirAll(podDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(podDir, "podman.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	if err := verifyUserSocketPath(sockPath, uid); err != nil {
		t.Fatalf("verifyUserSocketPath valid: %v", err)
	}
	if err := verifyUserSocketPath(sockPath, uid+1); err == nil {
		t.Errorf("verifyUserSocketPath accepted mismatched uid")
	}

	// Symlinked socket rejected
	symSock := filepath.Join(podDir, "sym.sock")
	if err := os.Symlink(sockPath, symSock); err != nil {
		t.Fatal(err)
	}
	if err := verifyUserSocketPath(symSock, uid); err == nil {
		t.Errorf("verifyUserSocketPath accepted symlinked socket")
	}

	// Symlinked podman/ dir rejected
	symPodDir := filepath.Join(runUser, "sympod")
	if err := os.Symlink(podDir, symPodDir); err != nil {
		t.Fatal(err)
	}
	if err := verifyUserSocketPath(filepath.Join(symPodDir, "podman.sock"), uid); err == nil {
		t.Errorf("verifyUserSocketPath accepted symlinked podman dir")
	}

	// SO_PEERCRED verification on live unix socket
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := verifyPeerCred(conn, uid); err != nil {
		t.Fatalf("verifyPeerCred matching uid: %v", err)
	}
	if err := verifyPeerCred(conn, uid+1); err == nil {
		t.Errorf("verifyPeerCred accepted mismatched uid")
	}
}

func TestPodmanPathTraversalAndResources(t *testing.T) {
	base := shortTempDir(t)
	sockPath := filepath.Join(base, "p.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var (
		lastEscapedPath atomic.Value
		networksHits    atomic.Int32
		failVolumes     atomic.Bool
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/v5.0.0/libpod/networks/json", func(w http.ResponseWriter, r *http.Request) {
		networksHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"name":"podman","driver":"bridge","subnets":[{"subnet":"10.88.0.0/16"}]}]`))
	})
	mux.HandleFunc("/v5.0.0/libpod/volumes/json", func(w http.ResponseWriter, r *http.Request) {
		if failVolumes.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/v5.0.0/libpod/images/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/v5.0.0/libpod/system/df", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Volumes":[]}`))
	})
	mux.HandleFunc("/v5.0.0/libpod/containers/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/v5.0.0/libpod/networks/podman/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"containers":{"c1":{}}}`))
	})
	mux.HandleFunc("/v5.0.0/libpod/images/", func(w http.ResponseWriter, r *http.Request) {
		lastEscapedPath.Store(r.URL.EscapedPath())
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte(`{"Id":"sha256:123"}`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	sc := newScope("system", "", true, 0, 0, "/root", filepath.Join(base, "q"), sockPath)

	// Path traversal / injection inputs must be rejected before hitting socket
	badInputs := []struct{ kind, name string }{
		{"network", ""},
		{"network", "../containers/json"},
		{"network", "a/b"},
		{"network", "net?force=true"},
		{"network", "net#frag"},
		{"network", "net name"},
		{"network", "net\n"},
		{"volume", "../secret"},
		{"volume", "a/b"},
		{"volume", "vol?force=true"},
		{"image", ""},
		{"image", "../containers/json"},
		{"image", "repo/img?force=true"},
		{"image", "repo/img#frag"},
		{"image", "repo/img\x00"},
		{"container", "abc"},
	}
	for _, tc := range badInputs {
		if _, err := sc.InspectRaw(context.Background(), tc.kind, tc.name); err == nil {
			t.Errorf("InspectRaw(%q, %q) = nil err, want error", tc.kind, tc.name)
		}
		if err := sc.DeleteResource(context.Background(), tc.kind, tc.name); err == nil {
			t.Errorf("DeleteResource(%q, %q) = nil err, want error", tc.kind, tc.name)
		}
	}

	// Valid image with repo slash is properly path-escaped
	raw, err := sc.InspectRaw(context.Background(), "image", "docker.io/library/nginx:latest")
	if err != nil {
		t.Fatalf("InspectRaw valid image: %v", err)
	}
	if !strings.Contains(string(raw), "sha256:123") {
		t.Fatalf("unexpected inspect body: %s", raw)
	}
	if got, _ := lastEscapedPath.Load().(string); got != "/v5.0.0/libpod/images/docker.io%2Flibrary%2Fnginx:latest/json" {
		t.Errorf("escaped inspect path = %q", got)
	}
	if err := sc.DeleteResource(context.Background(), "image", "docker.io/library/nginx:latest"); err != nil {
		t.Fatalf("DeleteResource valid image: %v", err)
	}
	if got, _ := lastEscapedPath.Load().(string); got != "/v5.0.0/libpod/images/docker.io%2Flibrary%2Fnginx:latest" {
		t.Errorf("escaped delete path = %q", got)
	}

	// Resources calls /networks/json only ONCE
	res, err := sc.Resources(context.Background())
	if err != nil {
		t.Fatalf("Resources: %v", err)
	}
	if len(res) != 1 || res[0].Name != "podman" || !res[0].Used {
		t.Fatalf("Resources = %+v", res)
	}
	if got := networksHits.Load(); got != 1 {
		t.Errorf("/networks/json called %d times, want 1", got)
	}

	// Resources must NOT silently swallow Podman errors
	failVolumes.Store(true)
	if _, err := sc.Resources(context.Background()); err == nil {
		t.Errorf("Resources swallowed /volumes/json error, want error")
	}
}

func TestLogsValidationAndClamping(t *testing.T) {
	if got := clampLogLines(0); got != defaultLogLines {
		t.Errorf("clampLogLines(0) = %d, want %d", got, defaultLogLines)
	}
	if got := clampLogLines(-10); got != defaultLogLines {
		t.Errorf("clampLogLines(-10) = %d, want %d", got, defaultLogLines)
	}
	if got := clampLogLines(999999); got != maxLogLines {
		t.Errorf("clampLogLines(999999) = %d, want %d", got, maxLogLines)
	}
	if got := clampLogLines(42); got != 42 {
		t.Errorf("clampLogLines(42) = %d, want 42", got)
	}

	sc := &Scope{ID: "system", System: true}
	// Globs and non-quadlet names rejected before exec
	for _, bad := range []string{"*.container", "a?.container", "a[0].container", "sshd.service", "-u.container"} {
		if _, err := sc.Logs(context.Background(), bad, 10, ""); err == nil {
			t.Errorf("Logs(%q) = nil err, want error", bad)
		}
	}
	// Malicious since values rejected before exec
	for _, badSince := range []string{"--output=json", "-1h", "1h\n--all", "1h\x00"} {
		if _, err := sc.Logs(context.Background(), "app.container", 10, badSince); err == nil {
			t.Errorf("Logs with since=%q = nil err, want error", badSince)
		}
	}
	// Valid since accepted by validSince
	for _, okSince := range []string{"", "2026-01-01 00:00:00", "1 hour ago", "yesterday"} {
		if err := validSince(okSince); err != nil {
			t.Errorf("validSince(%q) unexpected err: %v", okSince, err)
		}
	}
}

func TestHTTPHandlersSecurityAndStatusCodes(t *testing.T) {
	tmp := t.TempDir()
	h := &Host{scopes: map[string]*Scope{}}
	sc := &Scope{
		ID:         "system",
		System:     true,
		QuadletDir: tmp,
	}
	h.add(sc)
	// Deduplication check
	h.add(&Scope{ID: "system", System: true, QuadletDir: "/should-not-overwrite"})
	if len(h.order) != 1 || h.Get("system").QuadletDir != tmp {
		t.Fatalf("Host.add did not deduplicate: order=%v dir=%s", h.order, h.Get("system").QuadletDir)
	}

	token := "0123456789abcdef0123456789abcdef"
	srv := newServer(h, "test-host", token)
	handler := srv.routes()

	doReq := func(method, target, authHeader string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		if authHeader != "" {
			req.Header.Set(api.HeaderAuth, authHeader)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Health requires no auth
	if rec := doReq(http.MethodGet, api.PathHealth, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("healthz = %d, want 200", rec.Code)
	}

	// Auth checks (missing, short wrong, same-length wrong, valid)
	for _, badAuth := range []string{"", "Bearer short", "Bearer " + strings.Repeat("x", len(token)), "Basic " + token} {
		if rec := doReq(http.MethodGet, api.PathMetrics, badAuth, nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("auth(%q) = %d, want 401", badAuth, rec.Code)
		}
	}
	authOK := "Bearer " + token
	if rec := doReq(http.MethodGet, api.PathMetrics, authOK, nil); rec.Code != http.StatusOK {
		t.Fatalf("valid auth = %d, want 200", rec.Code)
	}

	// handleAction rejects non-Quadlet units and leading-dash flags with 400
	for _, badUnit := range []string{"sshd.service", "reboot.target", "-f.container", "--all.container", "app*.container"} {
		rec := doReq(http.MethodPost, "/v1/units/"+badUnit+"/restart?scope=system", authOK, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("action on %q = %d, want 400 (body: %s)", badUnit, rec.Code, rec.Body.String())
		}
	}

	// handleAction rejects unknown action with 400
	if rec := doReq(http.MethodPost, "/v1/units/app.container/mask?scope=system", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown action = %d, want 400", rec.Code)
	}

	// handleLogs rejects non-numeric and negative lines with 400
	for _, q := range []string{"lines=abc", "lines=-5", "lines=10&since=--all"} {
		rec := doReq(http.MethodGet, "/v1/units/app.container/logs?scope=system&"+q, authOK, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("logs?%s = %d, want 400 (body: %s)", q, rec.Code, rec.Body.String())
		}
	}

	// handleGetFile / handleDeleteFile return 404 on missing file, 400 on invalid name
	if rec := doReq(http.MethodGet, "/v1/units/missing.container/file?scope=system", authOK, nil); rec.Code != http.StatusNotFound {
		t.Errorf("GET missing file = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/units/missing.container/file?scope=system", authOK, nil); rec.Code != http.StatusNotFound {
		t.Errorf("DELETE missing file = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/v1/units/sshd.service/file?scope=system", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("GET invalid unit = %d, want 400", rec.Code)
	}

	// handlePutFile and handleValidate return 413 on oversized (>1 MiB) body
	oversized := bytes.Repeat([]byte("a"), maxRequestBodyBytes+1)
	if rec := doReq(http.MethodPut, "/v1/units/app.container/file?scope=system", authOK, oversized); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("PUT oversized = %d, want 413 (body: %s)", rec.Code, rec.Body.String())
	}
	if rec := doReq(http.MethodPost, "/v1/units/app.container/validate?scope=system", authOK, oversized); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("POST validate oversized = %d, want 413 (body: %s)", rec.Code, rec.Body.String())
	}

	// Inspect / DeleteResource return 400 on bad kind/name
	if rec := doReq(http.MethodGet, "/v1/resources/inspect?scope=system&kind=network&name=../containers/json", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("inspect traversal = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/v1/resources?scope=system&kind=volume&name=a/b", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("delete traversal = %d, want 400", rec.Code)
	}

	// Error responses on sanitized 500/502 should be valid JSON and not leak host paths
	symPath := filepath.Join(tmp, "sym.container")
	if err := os.Symlink("/etc/passwd", symPath); err != nil {
		t.Fatal(err)
	}
	rec := doReq(http.MethodGet, "/v1/units/sym.container/file?scope=system", authOK, nil)
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("GET symlink file = %d, want 500", rec.Code)
	}
	var errBody map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("error body not json: %v", err)
	}
	if strings.Contains(errBody["error"], tmp) || strings.Contains(errBody["error"], "/etc/passwd") {
		t.Errorf("error leaked internal path: %q", errBody["error"])
	}
}

func TestConfigureListenSecurity(t *testing.T) {
	// Loopback plaintext allowed
	for _, addr := range []string{"127.0.0.1:7666", "[::1]:7666", "localhost:7666"} {
		cfg, insecure, err := configureListenSecurity(addr, "", "", "", false)
		if err != nil || cfg != nil || insecure {
			t.Errorf("configureListenSecurity(%q) = (%v, %v, %v), want (nil, false, nil)", addr, cfg, insecure, err)
		}
	}

	// Non-loopback plaintext refused by default
	for _, addr := range []string{"0.0.0.0:7666", ":7666", "[::]:7666", "10.0.0.5:7666", "agent.example.com:7666"} {
		if _, _, err := configureListenSecurity(addr, "", "", "", false); err == nil {
			t.Errorf("configureListenSecurity(%q, allowInsecure=false) = nil err, want refusal", addr)
		}
	}

	// Non-loopback plaintext allowed when explicitly opted in
	cfg, insecure, err := configureListenSecurity("100.64.0.5:7666", "", "", "", true)
	if err != nil || cfg != nil || !insecure {
		t.Errorf("configureListenSecurity(allowInsecure=true) = (%v, %v, %v), want (nil, true, nil)", cfg, insecure, err)
	}

	// Mismatched cert/key or CA without cert rejected
	if _, _, err := configureListenSecurity("0.0.0.0:7666", "cert.pem", "", "", false); err == nil {
		t.Errorf("cert without key accepted")
	}
	if _, _, err := configureListenSecurity("0.0.0.0:7666", "", "key.pem", "", false); err == nil {
		t.Errorf("key without cert accepted")
	}
	if _, _, err := configureListenSecurity("127.0.0.1:7666", "", "", "ca.pem", false); err == nil {
		t.Errorf("client CA without cert/key accepted")
	}

	// TLS 1.3 and mTLS configuration
	caPEM := generateSelfSignedCAPEM(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, insecure, err = configureListenSecurity("0.0.0.0:7666", "cert.pem", "key.pem", "", false)
	if err != nil || insecure || cfg == nil {
		t.Fatalf("TLS config failed: (%v, %v, %v)", cfg, insecure, err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("TLS MinVersion = %#x, want TLS 1.3 (%#x)", cfg.MinVersion, tls.VersionTLS13)
	}
	if cfg.ClientAuth != tls.NoClientCert {
		t.Errorf("ClientAuth without CA = %v, want NoClientCert", cfg.ClientAuth)
	}

	cfg, insecure, err = configureListenSecurity("0.0.0.0:7666", "cert.pem", "key.pem", caPath, false)
	if err != nil || insecure || cfg == nil {
		t.Fatalf("mTLS config failed: (%v, %v, %v)", cfg, insecure, err)
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("mTLS MinVersion = %#x, want TLS 1.3", cfg.MinVersion)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Errorf("mTLS ClientAuth = %v, ClientCAs = %v", cfg.ClientAuth, cfg.ClientCAs)
	}
}

func generateSelfSignedCAPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
