package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	api "github.com/rookerylabs/rookery-agent-api"
)

func TestDiscoverSubdirectoriesAndSymlinkedFolders(t *testing.T) {
	tmp := t.TempDir()
	quadDir := filepath.Join(tmp, "systemd")
	if err := os.MkdirAll(filepath.Join(quadDir, "media", "arr"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(quadDir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(quadDir, "alpha", "deeper"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(quadDir, "zeta"), 0o700); err != nil {
		t.Fatal(err)
	}

	// External git repo folder symlinked into quadletDir (issue #1 scenario).
	repoServices := filepath.Join(tmp, "repo", "hosts", "apollo", "services")
	repoPaperless := filepath.Join(repoServices, "paperless")
	if err := os.MkdirAll(repoPaperless, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(repoServices, filepath.Join(quadDir, "apollo")); err != nil {
		t.Fatal(err)
	}

	// Regular unit files across root, nested dirs, and symlinked folder.
	writeUnit := func(p, content string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeUnit(filepath.Join(quadDir, "root.container"), "[Container]\nImage=alpine\n")
	writeUnit(filepath.Join(quadDir, "media", "jellyfin.container"), "[Container]\nImage=jellyfin\n")
	writeUnit(filepath.Join(quadDir, "media", "arr", "sonarr.container"), "[Container]\nImage=sonarr\n")
	writeUnit(filepath.Join(repoPaperless, "paperless.container"), "[Container]\nImage=paperless\n")
	writeUnit(filepath.Join(quadDir, ".git", "hidden.container"), "[Container]\nImage=hidden\n")

	// Duplicate basenames: top-level beats subdir; shallower & alphabetically earlier beats deeper/later.
	writeUnit(filepath.Join(quadDir, "dup.container"), "[Container]\nImage=root-wins\n")
	writeUnit(filepath.Join(quadDir, "alpha", "dup.container"), "[Container]\nImage=alpha-loses\n")
	writeUnit(filepath.Join(quadDir, "alpha", "nested.container"), "[Container]\nImage=alpha-wins\n")
	writeUnit(filepath.Join(quadDir, "zeta", "nested.container"), "[Container]\nImage=zeta-loses\n")
	writeUnit(filepath.Join(quadDir, "alpha", "deeper", "nested.container"), "[Container]\nImage=deeper-loses\n")

	// Direct symlink files MUST be rejected in both root and subdirectories.
	outside := filepath.Join(tmp, "secret.txt")
	writeUnit(outside, "TOP-SECRET")
	if err := os.Symlink(outside, filepath.Join(quadDir, "evil-root.container")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(quadDir, "media", "evil-sub.container")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repoPaperless, "evil-linked.container")); err != nil {
		t.Fatal(err)
	}

	sc := &Scope{
		ID:         "alice",
		User:       "alice",
		System:     false,
		UID:        os.Getuid(),
		GID:        os.Getgid(),
		Home:       tmp,
		QuadletDir: quadDir,
	}

	units, err := sc.discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	byName := map[string]api.Unit{}
	for _, u := range units {
		byName[u.Name] = u
	}

	for _, forbidden := range []string{"hidden.container", "evil-root.container", "evil-sub.container", "evil-linked.container"} {
		if _, found := byName[forbidden]; found {
			t.Errorf("discover should not include %q", forbidden)
		}
	}

	wantSubdir := map[string]string{
		"root.container":      "",
		"jellyfin.container":  "media",
		"sonarr.container":    "media/arr",
		"paperless.container": "apollo/paperless",
		"dup.container":       "",
		"nested.container":    "alpha",
	}
	if len(units) != len(wantSubdir) {
		t.Fatalf("discovered %d units (%+v), want %d", len(units), units, len(wantSubdir))
	}
	for name, subdir := range wantSubdir {
		u, ok := byName[name]
		if !ok {
			t.Errorf("missing expected unit %q", name)
			continue
		}
		if u.Subdir != subdir {
			t.Errorf("unit %q Subdir = %q, want %q", name, u.Subdir, subdir)
		}
	}

	// Real absolute path on disk for unit inside symlinked directory.
	wantRealPaperless, err := filepath.EvalSymlinks(filepath.Join(repoPaperless, "paperless.container"))
	if err != nil {
		t.Fatal(err)
	}
	if got := byName["paperless.container"].Path; got != wantRealPaperless {
		t.Errorf("paperless.container Path = %q, want real path %q", got, wantRealPaperless)
	}
}

func TestDiscoverSymlinkCycleGuard(t *testing.T) {
	tmp := t.TempDir()
	quadDir := filepath.Join(tmp, "systemd")
	dirA := filepath.Join(quadDir, "a")
	dirB := filepath.Join(quadDir, "b")
	if err := os.MkdirAll(dirA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dirB, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirA, "app.container"), []byte("[Container]\nImage=alpine\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Self-loop and mutual cycle symlinks.
	if err := os.Symlink(quadDir, filepath.Join(quadDir, "selfloop")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dirB, filepath.Join(dirA, "to-b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dirA, filepath.Join(dirB, "to-a")); err != nil {
		t.Fatal(err)
	}

	sc := &Scope{ID: "system", System: true, QuadletDir: quadDir}
	units, err := sc.discover()
	if err != nil {
		t.Fatalf("discover failed on symlink cycle: %v", err)
	}
	if len(units) != 1 || units[0].Name != "app.container" || units[0].Subdir != "a" {
		t.Fatalf("discover with cycles = %+v, want [a/app.container]", units)
	}
}

func TestDiscoverDepthLimit(t *testing.T) {
	tmp := t.TempDir()
	quadDir := filepath.Join(tmp, "systemd")
	cur := quadDir
	for i := 1; i <= maxDiscoverDepth+1; i++ {
		cur = filepath.Join(cur, fmt.Sprintf("d%d", i))
		if err := os.MkdirAll(cur, 0o700); err != nil {
			t.Fatal(err)
		}
		if i == maxDiscoverDepth {
			if err := os.WriteFile(filepath.Join(cur, "atlimit.container"), []byte("[Container]\nImage=a\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if i == maxDiscoverDepth+1 {
			if err := os.WriteFile(filepath.Join(cur, "toodeep.container"), []byte("[Container]\nImage=b\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	sc := &Scope{ID: "system", System: true, QuadletDir: quadDir}
	units, err := sc.discover()
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(units) != 1 || units[0].Name != "atlimit.container" {
		t.Fatalf("discover depth limit = %+v, want only atlimit.container", units)
	}
}

func TestSubdirFileOperations(t *testing.T) {
	tmp := t.TempDir()
	quadDir := filepath.Join(tmp, "systemd")
	subDir := filepath.Join(quadDir, "stack")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	extRepo := filepath.Join(tmp, "repo", "svc")
	if err := os.MkdirAll(extRepo, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(extRepo, filepath.Join(quadDir, "linked")); err != nil {
		t.Fatal(err)
	}

	subFile := filepath.Join(subDir, "web.container")
	if err := os.WriteFile(subFile, []byte("[Container]\nImage=nginx:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkedFile := filepath.Join(extRepo, "worker.container")
	if err := os.WriteFile(linkedFile, []byte("[Container]\nImage=busybox:1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sc := &Scope{
		ID:         "alice",
		User:       "alice",
		System:     false,
		UID:        os.Getuid(),
		GID:        os.Getgid(),
		Home:       tmp,
		QuadletDir: quadDir,
	}

	// ReadFile works for both nested subdir and symlinked subdir.
	gotSub, err := sc.ReadFile("web.container")
	if err != nil || !strings.Contains(string(gotSub), "nginx:1") {
		t.Fatalf("ReadFile(web.container) = %q, %v", gotSub, err)
	}
	gotLinked, err := sc.ReadFile("worker.container")
	if err != nil || !strings.Contains(string(gotLinked), "busybox:1") {
		t.Fatalf("ReadFile(worker.container) = %q, %v", gotLinked, err)
	}

	// WriteFile updates existing subdir units IN PLACE (not at root).
	if err := sc.WriteFile("web.container", []byte("[Container]\nImage=nginx:2\n")); err != nil {
		t.Fatalf("WriteFile(web.container): %v", err)
	}
	if _, err := os.Lstat(filepath.Join(quadDir, "web.container")); !os.IsNotExist(err) {
		t.Errorf("WriteFile unexpectedly created duplicate at QuadletDir root")
	}
	onDisk, _ := os.ReadFile(subFile)
	if !strings.Contains(string(onDisk), "nginx:2") {
		t.Errorf("subFile content = %q, want nginx:2", onDisk)
	}

	if err := sc.WriteFile("worker.container", []byte("[Container]\nImage=busybox:2\n")); err != nil {
		t.Fatalf("WriteFile(worker.container): %v", err)
	}
	onDiskLinked, _ := os.ReadFile(linkedFile)
	if !strings.Contains(string(onDiskLinked), "busybox:2") {
		t.Errorf("linkedFile content = %q, want busybox:2", onDiskLinked)
	}

	// Brand-new unit writes to QuadletDir root.
	if err := sc.WriteFile("brandnew.container", []byte("[Container]\nImage=alpine\n")); err != nil {
		t.Fatalf("WriteFile(brandnew.container): %v", err)
	}
	if _, err := os.Lstat(filepath.Join(quadDir, "brandnew.container")); err != nil {
		t.Errorf("brand-new unit not created at root: %v", err)
	}

	// RemoveFile removes files from their actual parent directories.
	if err := sc.RemoveFile("web.container"); err != nil {
		t.Fatalf("RemoveFile(web.container): %v", err)
	}
	if _, err := os.Lstat(subFile); !os.IsNotExist(err) {
		t.Errorf("web.container still exists after RemoveFile")
	}
	if err := sc.RemoveFile("worker.container"); err != nil {
		t.Fatalf("RemoveFile(worker.container): %v", err)
	}
	if _, err := os.Lstat(linkedFile); !os.IsNotExist(err) {
		t.Errorf("worker.container still exists after RemoveFile")
	}
}

func TestResolveSubdirOwnershipEnforcement(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkName := "linked"
	if err := os.Symlink(realDir, filepath.Join(tmp, linkName)); err != nil {
		t.Fatal(err)
	}
	lfi, err := os.Lstat(filepath.Join(tmp, linkName))
	if err != nil {
		t.Fatal(err)
	}

	uid := os.Getuid()
	if _, _, ok := resolveSubdir(tmp, linkName, lfi, true, uid); !ok {
		t.Errorf("resolveSubdir rejected symlinked dir owned by expected uid %d", uid)
	}
	if _, _, ok := resolveSubdir(tmp, linkName, lfi, true, uid+1); ok {
		t.Errorf("resolveSubdir accepted symlinked dir owned by uid %d when expecting %d", uid, uid+1)
	}

	// Direct symlink to file must always be rejected.
	targetFile := filepath.Join(tmp, "file.container")
	if err := os.WriteFile(targetFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(targetFile, filepath.Join(tmp, "filelink")); err != nil {
		t.Fatal(err)
	}
	flfi, _ := os.Lstat(filepath.Join(tmp, "filelink"))
	if _, _, ok := resolveSubdir(tmp, "filelink", flfi, false, uid); ok {
		t.Errorf("resolveSubdir accepted symlink to regular file")
	}

	// Hidden dir must be rejected.
	hidden := filepath.Join(tmp, ".git")
	if err := os.MkdirAll(hidden, 0o700); err != nil {
		t.Fatal(err)
	}
	hlfi, _ := os.Lstat(hidden)
	if _, _, ok := resolveSubdir(tmp, ".git", hlfi, false, uid); ok {
		t.Errorf("resolveSubdir accepted hidden .git directory")
	}
}

func TestHostRefreshDynamicScopesAndConcurrency(t *testing.T) {
	// Manually constructed Host (no sysQuadlet/sysSock) does not drop scopes on Refresh.
	manual := &Host{scopes: map[string]*Scope{}}
	manual.add(&Scope{ID: "system", System: true})
	manual.Refresh()
	if manual.Get("system") == nil {
		t.Fatalf("Refresh wiped manually constructed Host")
	}

	// Configured Host dynamically picks up newly added user scopes and preserves existing instances.
	sys := &Scope{ID: "system", System: true, QuadletDir: "/etc/containers/systemd", sock: "/run/podman/podman.sock"}
	alice := &Scope{ID: "alice", User: "alice", UID: 1000, GID: 1000, Home: "/home/alice", QuadletDir: "/home/alice/.config/containers/systemd", sock: "/run/user/1000/podman/podman.sock"}
	bob := &Scope{ID: "bob", User: "bob", UID: 1001, GID: 1001, Home: "/home/bob", QuadletDir: "/home/bob/.config/containers/systemd", sock: "/run/user/1001/podman/podman.sock"}

	var (
		mu      sync.Mutex
		current = []*Scope{sys, alice}
	)
	h := &Host{
		scopes: map[string]*Scope{},
		refreshFn: func(_, _ string) []*Scope {
			mu.Lock()
			defer mu.Unlock()
			out := make([]*Scope, len(current))
			for i, sc := range current {
				cp := *sc
				out[i] = &cp
			}
			return out
		},
	}
	h.Refresh()
	origAlice := h.Get("alice")
	if origAlice == nil || h.Get("bob") != nil {
		t.Fatalf("initial scopes = %v, want [system alice]", h.Labels())
	}

	// Add bob dynamically.
	mu.Lock()
	current = []*Scope{sys, alice, bob}
	mu.Unlock()
	h.Refresh()

	if h.Get("bob") == nil {
		t.Fatalf("Refresh did not add new user scope bob")
	}
	if h.Get("alice") != origAlice {
		t.Errorf("Refresh replaced unchanged scope alice instead of preserving instance")
	}

	// Concurrent reads and refreshes under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if n%2 == 0 {
					h.Refresh()
				} else {
					_ = h.Get("alice")
					_ = h.List()
					_ = h.Labels()
				}
			}
		}(i)
	}
	wg.Wait()
}
