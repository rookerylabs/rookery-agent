package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	api "github.com/rookerylabs/rookery-agent-api"
)

func TestExtractUnitImage(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
		wantErr bool
	}{
		{
			name:    "container image",
			content: "# comment\n[Unit]\nDescription=App\n[Container]\n# Image=commented\n; Image=also-commented\nImage=ghcr.io/rookerylabs/app:v1.2.3\n",
			want:    "ghcr.io/rookerylabs/app:v1.2.3",
		},
		{
			name:    "image unit",
			content: "[Image]\nImage=docker.io/library/postgres:16-alpine\n",
			want:    "docker.io/library/postgres:16-alpine",
		},
		{
			name:    "ignores image in other sections",
			content: "[Unit]\nImage=wrong:latest\n[Service]\nImage=also-wrong\n",
			wantErr: true,
		},
		{
			name:    "missing image",
			content: "[Container]\nExec=/bin/true\n",
			wantErr: true,
		},
		{
			name:    "leading dash rejected",
			content: "[Container]\nImage=--tls-verify=false\n",
			wantErr: true,
		},
		{
			name:    "whitespace rejected",
			content: "[Container]\nImage=alpine latest\n",
			wantErr: true,
		},
		{
			name:    "empty value rejected",
			content: "[Container]\nImage=   \n",
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractUnitImage([]byte(tc.content))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("extractUnitImage() = %q, nil; want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("extractUnitImage() unexpected err: %v", err)
			}
			if got != tc.want {
				t.Errorf("extractUnitImage() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidSecretName(t *testing.T) {
	for _, ok := range []string{"db_pass", "my.secret-1", "A", "0123456789"} {
		if err := validSecretName(ok); err != nil {
			t.Errorf("validSecretName(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-lead", ".dot", "_under", "a/b", "has space", "a:b", "line\nbreak", strings.Repeat("a", 129)} {
		if err := validSecretName(bad); err == nil {
			t.Errorf("validSecretName(%q) = nil, want error", bad)
		}
	}
}

func TestPruneImagesAndListSecretsPodman(t *testing.T) {
	base := shortTempDir(t)
	sockPath := filepath.Join(base, "podman.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var lastPruneQuery atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v5.0.0/libpod/images/prune", func(w http.ResponseWriter, r *http.Request) {
		lastPruneQuery.Store(r.URL.RawQuery)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"Id":"sha256:aaa","Size":1000},
			{"Id":"sha256:bbb","Size":2500},
			{"Id":"sha256:err","Size":9999,"Err":"in use"}
		]`))
	})
	mux.HandleFunc("GET /v5.0.0/libpod/secrets/json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"ID":"sec1","CreatedAt":"2026-01-02T03:04:05Z","Spec":{"Name":"db_password"}},
			{"ID":"sec2","Created":"2026-02-03T04:05:06Z","Name":"api_key"}
		]`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	sc := newScope("system", "", true, 0, 0, "/root", filepath.Join(base, "q"), sockPath)

	res, err := sc.PruneImages(context.Background(), false)
	if err != nil {
		t.Fatalf("PruneImages(false): %v", err)
	}
	if q, _ := lastPruneQuery.Load().(string); q != "" {
		t.Errorf("prune(false) query = %q, want empty", q)
	}
	if len(res.Deleted) != 2 || res.Deleted[0] != "sha256:aaa" || res.Deleted[1] != "sha256:bbb" || res.ReclaimedBytes != 3500 {
		t.Fatalf("PruneImages = %+v", res)
	}

	if _, err := sc.PruneImages(context.Background(), true); err != nil {
		t.Fatalf("PruneImages(true): %v", err)
	}
	if q, _ := lastPruneQuery.Load().(string); q != "all=true" {
		t.Errorf("prune(true) query = %q, want all=true", q)
	}

	secrets, err := sc.ListSecrets(context.Background())
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if len(secrets) != 2 {
		t.Fatalf("ListSecrets len = %d, want 2", len(secrets))
	}
	if secrets[0].ID != "sec1" || secrets[0].Name != "db_password" || secrets[0].Created != "2026-01-02T03:04:05Z" {
		t.Errorf("secrets[0] = %+v", secrets[0])
	}
	if secrets[1].ID != "sec2" || secrets[1].Name != "api_key" || secrets[1].Created != "2026-02-03T04:05:06Z" {
		t.Errorf("secrets[1] = %+v", secrets[1])
	}
}

func TestUpdateAndSecretSubprocessFlow(t *testing.T) {
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	quadDir := filepath.Join(tmp, "quadlets")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(quadDir, 0o700); err != nil {
		t.Fatal(err)
	}

	podmanArgsFile := filepath.Join(tmp, "podman.args")
	podmanStdinFile := filepath.Join(tmp, "podman.stdin")
	systemctlArgsFile := filepath.Join(tmp, "systemctl.args")

	fakePodman := `#!/bin/sh
echo "$*" > "` + podmanArgsFile + `"
if [ "$1" = "secret" ] && [ "$2" = "create" ]; then
  cat > "` + podmanStdinFile + `"
  echo "secret-id-123"
  exit 0
fi
if [ "$1" = "pull" ]; then
  echo "pulled $3"
  exit 0
fi
exit 0
`
	fakeSystemctl := `#!/bin/sh
echo "$*" > "` + systemctlArgsFile + `"
exit 0
`
	if err := os.WriteFile(filepath.Join(binDir, "podman"), []byte(fakePodman), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(fakeSystemctl), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))

	if err := os.WriteFile(filepath.Join(quadDir, "app.container"), []byte("[Container]\nImage=ghcr.io/acme/app:latest\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sc := &Scope{ID: "system", System: true, QuadletDir: quadDir}

	// UpdateUnit pulls image and restarts service.
	res, err := sc.UpdateUnit(context.Background(), "app.container")
	if err != nil {
		t.Fatalf("UpdateUnit: %v", err)
	}
	if !res.Pulled || !res.Restarted || res.Image != "ghcr.io/acme/app:latest" {
		t.Fatalf("UpdateUnit result = %+v", res)
	}
	gotPodmanArgs, _ := os.ReadFile(podmanArgsFile)
	if strings.TrimSpace(string(gotPodmanArgs)) != "pull -- ghcr.io/acme/app:latest" {
		t.Errorf("podman args = %q", string(gotPodmanArgs))
	}
	gotSystemctlArgs, _ := os.ReadFile(systemctlArgsFile)
	if strings.TrimSpace(string(gotSystemctlArgs)) != "restart -- app.service" {
		t.Errorf("systemctl args = %q", string(gotSystemctlArgs))
	}

	// CreateSecret passes secret value strictly on stdin, NEVER on argv.
	secretVal := "s3cr3t-v@lue-never-on-argv"
	sec, err := sc.CreateSecret(context.Background(), "db_pass", secretVal)
	if err != nil {
		t.Fatalf("CreateSecret: %v", err)
	}
	if sec.ID != "secret-id-123" || sec.Name != "db_pass" {
		t.Fatalf("CreateSecret = %+v", sec)
	}
	gotPodmanArgs, _ = os.ReadFile(podmanArgsFile)
	if strings.Contains(string(gotPodmanArgs), secretVal) {
		t.Fatalf("secret value leaked into argv: %q", string(gotPodmanArgs))
	}
	if strings.TrimSpace(string(gotPodmanArgs)) != "secret create -- db_pass -" {
		t.Errorf("podman secret create args = %q", string(gotPodmanArgs))
	}
	gotStdin, _ := os.ReadFile(podmanStdinFile)
	if string(gotStdin) != secretVal {
		t.Errorf("podman stdin = %q, want %q", string(gotStdin), secretVal)
	}

	// DeleteSecret passes `-- <name>`.
	if err := sc.DeleteSecret(context.Background(), "db_pass"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	gotPodmanArgs, _ = os.ReadFile(podmanArgsFile)
	if strings.TrimSpace(string(gotPodmanArgs)) != "secret rm -- db_pass" {
		t.Errorf("podman secret rm args = %q", string(gotPodmanArgs))
	}
}

func TestParityHTTPHandlers(t *testing.T) {
	base := shortTempDir(t)
	quadDir := filepath.Join(base, "quadlets")
	if err := os.MkdirAll(quadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(quadDir, "noimg.container"), []byte("[Container]\nExec=/bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(quadDir, "sym.container")); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(base, "p.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	podMux := http.NewServeMux()
	podMux.HandleFunc("POST /v5.0.0/libpod/images/prune", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"Id":"sha256:1","Size":512}]`))
	})
	podMux.HandleFunc("GET /v5.0.0/libpod/secrets/json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"ID":"id1","Spec":{"Name":"tok"}}]`))
	})
	podMux.HandleFunc("GET /v5.0.0/libpod/info", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":{"Version":"5.3.0"},"store":{"containerStore":{"number":2,"running":1}}}`))
	})
	podSrv := &http.Server{Handler: podMux}
	go func() { _ = podSrv.Serve(ln) }()
	defer podSrv.Close()

	h := &Host{scopes: map[string]*Scope{}}
	sc := newScope("system", "", true, 0, 0, "/root", quadDir, sockPath)
	h.add(sc)

	token := "fedcba9876543210fedcba9876543210"
	srv := newServer(h, "agent-node", token)
	handler := srv.routes()
	authOK := "Bearer " + token

	doReq := func(method, target, auth string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, bytes.NewReader(body))
		if auth != "" {
			req.Header.Set(api.HeaderAuth, auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Auth enforced on all new endpoints.
	for _, ep := range []struct{ method, path string }{
		{http.MethodPost, api.UnitUpdateURL("app.container") + "?scope=system"},
		{http.MethodPost, api.PathImagesPrune + "?scope=system"},
		{http.MethodGet, api.PathSecrets + "?scope=system"},
		{http.MethodPost, api.PathSecrets + "?scope=system"},
		{http.MethodDelete, api.PathSecrets + "?scope=system&name=tok"},
	} {
		if rec := doReq(ep.method, ep.path, "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without auth = %d, want 401", ep.method, ep.path, rec.Code)
		}
	}

	// Update validation & error codes.
	if rec := doReq(http.MethodPost, api.UnitUpdateURL("sshd.service")+"?scope=system", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("update invalid unit = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, api.UnitUpdateURL("missing.container")+"?scope=system", authOK, nil); rec.Code != http.StatusNotFound {
		t.Errorf("update missing unit = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodPost, api.UnitUpdateURL("noimg.container")+"?scope=system", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("update unit without Image= = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, api.UnitUpdateURL("sym.container")+"?scope=system", authOK, nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("update symlink unit = %d, want 500", rec.Code)
	}

	// Prune validation & happy path.
	if rec := doReq(http.MethodPost, api.PathImagesPrune+"?scope=system&all=notabool", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("prune invalid all = %d, want 400", rec.Code)
	}
	rec := doReq(http.MethodPost, api.PathImagesPrune+"?scope=system&all=true", authOK, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("prune = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
	var pr api.PruneResult
	if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil || len(pr.Deleted) != 1 || pr.ReclaimedBytes != 512 {
		t.Fatalf("prune body = %s (%v)", rec.Body.String(), err)
	}

	// Secrets GET, POST validation, oversized 413, DELETE validation.
	rec = doReq(http.MethodGet, api.PathSecrets+"?scope=system", authOK, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET secrets = %d, want 200", rec.Code)
	}
	var secs []api.Secret
	if err := json.Unmarshal(rec.Body.Bytes(), &secs); err != nil || len(secs) != 1 || secs[0].Name != "tok" {
		t.Fatalf("GET secrets body = %s (%v)", rec.Body.String(), err)
	}

	if rec := doReq(http.MethodPost, api.PathSecrets+"?scope=system", authOK, []byte("{bad")); rec.Code != http.StatusBadRequest {
		t.Errorf("POST secrets bad JSON = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, api.PathSecrets+"?scope=system", authOK, []byte(`{"name":"-bad","value":"x"}`)); rec.Code != http.StatusBadRequest {
		t.Errorf("POST secrets bad name = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, api.PathSecrets+"?scope=system", authOK, []byte(`{"name":"good","value":""}`)); rec.Code != http.StatusBadRequest {
		t.Errorf("POST secrets empty value = %d, want 400", rec.Code)
	}
	oversized := bytes.Repeat([]byte("a"), maxRequestBodyBytes+1)
	if rec := doReq(http.MethodPost, api.PathSecrets+"?scope=system", authOK, oversized); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("POST secrets oversized = %d, want 413", rec.Code)
	}
	if rec := doReq(http.MethodDelete, api.PathSecrets+"?scope=system&name=../evil", authOK, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("DELETE secrets bad name = %d, want 400", rec.Code)
	}

	// GET /v1/scopes returns agentVersion 0.5.0 and scope summaries.
	rec = doReq(http.MethodGet, api.PathScopes, authOK, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/scopes = %d, want 200", rec.Code)
	}
	var info api.HostInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatalf("decode /v1/scopes: %v", err)
	}
	if info.AgentVersion != "0.5.0" {
		t.Errorf("AgentVersion = %q, want 0.5.0", info.AgentVersion)
	}
	if len(info.Scopes) != 1 || info.Scopes[0].PodmanVersion != "5.3.0" {
		t.Errorf("Scopes = %+v", info.Scopes)
	}
}
