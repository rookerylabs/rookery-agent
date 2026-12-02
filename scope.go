package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	api "github.com/rookerylabs/rookery-agent-api"
)

const (
	maxSubprocessOutputBytes = 8 << 20  // 8 MiB cap on subprocess stdout/stderr
	maxPodmanRespBytes       = 16 << 20 // 16 MiB cap on Podman HTTP responses
	maxQuadletReadBytes      = 4 << 20  // 4 MiB cap on Quadlet file reads
	maxLogLines              = 10000
	defaultLogLines          = 200
)

var validUnitStemRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,200}$`)

// validationError represents a client input validation error (HTTP 400).
type validationError struct {
	msg string
}

func (e *validationError) Error() string { return e.msg }

func errValidation(format string, args ...any) error {
	return &validationError{msg: fmt.Sprintf(format, args...)}
}

// limitedBuffer caps bytes buffered in memory while still reporting all input
// bytes as consumed so child processes do not fail with EPIPE.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		b.truncated = true
	}
	_, _ = b.buf.Write(p)
	return origLen, nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

// sanitizedEnv returns the current environment with all ROOKERY_AGENT_*
// variables stripped, plus any extra key=value entries.
func sanitizedEnv(extra ...string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+len(extra))
	for _, kv := range env {
		if strings.HasPrefix(kv, "ROOKERY_AGENT_") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("response exceeds %d byte limit", limit)
	}
	return b, nil
}

// GeneratorCandidates lists the host paths probed for the Quadlet generator.
// Package var so tests can point it at a fixture script — mirrors
// rhost.GeneratorCandidates and quadlet.GeneratorCandidates.
var GeneratorCandidates = []string{
	"/usr/lib/systemd/system-generators/podman-system-generator",
	"/usr/lib/systemd/user-generators/podman-user-generator",
	"/usr/libexec/podman/quadlet",
	"/usr/lib/podman/quadlet",
}

// Scope is one systemd manager + podman store on this host: the system
// manager, or a single user's rootless session. A rootful agent holds one per
// scope on the host; it reaches user scopes by setuid to the user and running
// `systemctl --user` with their runtime dir + podman socket — no machined, so
// it works on every distro.
type Scope struct {
	ID         string // "system" or the username
	User       string // "" for the system scope
	System     bool
	UID        int
	GID        int
	Home       string
	QuadletDir string
	sock       string
	pod        *http.Client
}

func newScope(id, user string, system bool, uid, gid int, home, quadletDir, sock string) *Scope {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if !system && os.Geteuid() == 0 {
				if err := verifyUserSocketPath(sock, uid); err != nil {
					return nil, err
				}
			}
			var d net.Dialer
			conn, err := d.DialContext(ctx, "unix", sock)
			if err != nil {
				return nil, err
			}
			if !system && os.Geteuid() == 0 {
				if err := verifyPeerCred(conn, uid); err != nil {
					_ = conn.Close()
					return nil, err
				}
			}
			return conn, nil
		},
	}
	return &Scope{
		ID: id, User: user, System: system, UID: uid, GID: gid, Home: home,
		QuadletDir: quadletDir, sock: sock,
		pod: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func statUID(fi os.FileInfo) (uint32, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("unsupported stat_t")
	}
	return st.Uid, nil
}

// verifyUserSocketPath verifies that /run/user/<uid>, podman/, and podman.sock
// are not symlinks and are owned by uid before connecting as root.
func verifyUserSocketPath(sock string, uid int) error {
	cleanSock := filepath.Clean(sock)
	podmanDir := filepath.Dir(cleanSock)
	runUserDir := filepath.Dir(podmanDir)

	for _, dir := range []string{runUserDir, podmanDir} {
		fi, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("stat socket dir %s: %w", dir, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink in socket path %s", dir)
		}
		if !fi.IsDir() {
			return fmt.Errorf("socket parent %s is not a directory", dir)
		}
		owner, err := statUID(fi)
		if err != nil {
			return err
		}
		if owner != uint32(uid) {
			return fmt.Errorf("socket dir %s owned by uid %d, expected %d", dir, owner, uid)
		}
	}

	fi, err := os.Lstat(cleanSock)
	if err != nil {
		return fmt.Errorf("stat socket %s: %w", cleanSock, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink socket %s", cleanSock)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("path %s is not a unix socket", cleanSock)
	}
	owner, err := statUID(fi)
	if err != nil {
		return err
	}
	if owner != uint32(uid) {
		return fmt.Errorf("socket %s owned by uid %d, expected %d", cleanSock, owner, uid)
	}
	return nil
}

// verifyPeerCred checks SO_PEERCRED on a connected unix socket so a root agent
// never talks to a listener owned by a different user.
func verifyPeerCred(conn net.Conn, expectedUID int) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("podman connection is not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("unix syscall conn: %w", err)
	}
	var (
		ucred   *syscall.Ucred
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("unix control: %w", err)
	}
	if sockErr != nil {
		return fmt.Errorf("SO_PEERCRED: %w", sockErr)
	}
	if ucred.Uid != uint32(expectedUID) {
		return fmt.Errorf("peer uid %d does not match scope uid %d", ucred.Uid, expectedUID)
	}
	return nil
}

// Host is every scope the agent serves, keyed by Scope.ID.
// Safe for concurrent use across HTTP requests and dynamic refreshes.
type Host struct {
	mu         sync.RWMutex
	scopes     map[string]*Scope
	order      []string
	sysQuadlet string
	sysSock    string
	refreshFn  func(sysQuadlet, sysSock string) []*Scope
}

func (h *Host) add(s *Scope) {
	if s == nil || s.ID == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.addLocked(s)
}

func (h *Host) addLocked(s *Scope) {
	if h.scopes == nil {
		h.scopes = map[string]*Scope{}
	}
	if _, exists := h.scopes[s.ID]; exists {
		return
	}
	h.scopes[s.ID] = s
	h.order = append(h.order, s.ID)
}

// Get returns the scope for an ID, or nil.
func (h *Host) Get(id string) *Scope {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.scopes[id]
}

// List returns a snapshot of all configured scopes in deterministic order.
func (h *Host) List() []*Scope {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]*Scope, 0, len(h.order))
	for _, id := range h.order {
		if sc := h.scopes[id]; sc != nil {
			out = append(out, sc)
		}
	}
	return out
}

// Labels returns a snapshot of all scope IDs in deterministic order.
func (h *Host) Labels() []string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]string, len(h.order))
	copy(out, h.order)
	return out
}

// Refresh re-discovers host scopes when the host was constructed via
// discoverScopes (sysQuadlet and sysSock configured). Existing unchanged scopes
// are preserved so their HTTP transports keep pooled connections; newly added
// rootless users appear without restarting the agent.
func (h *Host) Refresh() {
	h.mu.RLock()
	sysQuadlet := h.sysQuadlet
	sysSock := h.sysSock
	fn := h.refreshFn
	h.mu.RUnlock()

	if fn == nil {
		if sysQuadlet == "" || sysSock == "" {
			return
		}
		fn = discoverScopeList
	}
	fresh := fn(sysQuadlet, sysSock)

	h.mu.Lock()
	defer h.mu.Unlock()
	nextScopes := make(map[string]*Scope, len(fresh))
	nextOrder := make([]string, 0, len(fresh))
	for _, cand := range fresh {
		if cand == nil || cand.ID == "" {
			continue
		}
		if _, dup := nextScopes[cand.ID]; dup {
			continue
		}
		if prev, ok := h.scopes[cand.ID]; ok && sameScopeIdentity(prev, cand) {
			nextScopes[cand.ID] = prev
		} else {
			nextScopes[cand.ID] = cand
		}
		nextOrder = append(nextOrder, cand.ID)
	}
	h.scopes = nextScopes
	h.order = nextOrder
}

func sameScopeIdentity(a, b *Scope) bool {
	return a.ID == b.ID &&
		a.User == b.User &&
		a.System == b.System &&
		a.UID == b.UID &&
		a.GID == b.GID &&
		a.Home == b.Home &&
		a.QuadletDir == b.QuadletDir &&
		a.sock == b.sock
}

// discoverScopes enumerates the host's scopes. As root: the system scope plus
// every human user (uid >= 1000) with a Quadlet tree — that user's rootless
// session. As non-root: only this process's own scope, so a user can still run
// an agent for just themselves.
func discoverScopes(systemQuadlet, systemSock string) *Host {
	h := &Host{
		scopes:     map[string]*Scope{},
		sysQuadlet: systemQuadlet,
		sysSock:    systemSock,
	}
	for _, sc := range discoverScopeList(systemQuadlet, systemSock) {
		h.addLocked(sc)
	}
	return h
}

func discoverScopeList(systemQuadlet, systemSock string) []*Scope {
	if os.Geteuid() != 0 {
		uid := os.Getuid()
		gid := os.Getgid()
		username := strconv.Itoa(uid)
		home, _ := os.UserHomeDir()
		if u, err := user.Current(); err == nil && u != nil {
			if u.Username != "" {
				username = u.Username
			}
			if parsedUID, err := strconv.Atoi(u.Uid); err == nil && parsedUID >= 0 {
				uid = parsedUID
			}
			if parsedGID, err := strconv.Atoi(u.Gid); err == nil && parsedGID >= 0 {
				gid = parsedGID
			}
			if home == "" {
				home = u.HomeDir
			}
		}
		return []*Scope{
			newScope(username, username, false, uid, gid, home,
				filepath.Join(home, ".config", "containers", "systemd"),
				userSock(uid)),
		}
	}
	out := []*Scope{
		newScope(api.SystemScopeID, "", true, 0, 0, "/root", systemQuadlet, systemSock),
	}
	for _, u := range quadletUsers() {
		uid, err := strconv.Atoi(u.Uid)
		if err != nil || uid < 0 {
			continue
		}
		gid, err := strconv.Atoi(u.Gid)
		if err != nil || gid < 0 {
			continue
		}
		out = append(out, newScope(u.Username, u.Username, false, uid, gid, u.HomeDir,
			filepath.Join(u.HomeDir, ".config", "containers", "systemd"),
			userSock(uid)))
	}
	return out
}

func userSock(uid int) string {
	return fmt.Sprintf("/run/user/%d/podman/podman.sock", uid)
}

// quadletUsers scans /etc/passwd for human accounts (uid 1000–60000) whose
// home has a safe ~/.config/containers/systemd tree — i.e. someone running
// rootless Quadlets. Mirrors the control plane's own user discovery.
func quadletUsers() []*user.User {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil
	}
	var out []*user.User
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 6 {
			continue
		}
		username := f[0]
		if username == "" || username == api.SystemScopeID {
			continue
		}
		uid, err := strconv.Atoi(f[2])
		if err != nil || uid < 1000 || uid > 60000 {
			continue
		}
		gid, err := strconv.Atoi(f[3])
		if err != nil || gid < 0 {
			continue
		}
		home := f[5]
		quadletDir := filepath.Join(home, ".config", "containers", "systemd")
		if err := verifyUserPathChain(home, quadletDir, uid); err != nil {
			continue
		}
		out = append(out, &user.User{Uid: f[2], Gid: f[3], Username: username, HomeDir: home})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

// ---- Symlink-safe user-scope directory validation --------------------------

func verifyDirOwnedBy(path string, uid int) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink in user path %s", path)
	}
	if !fi.IsDir() {
		return fmt.Errorf("user path %s is not a directory", path)
	}
	owner, err := statUID(fi)
	if err != nil {
		return err
	}
	if owner != uint32(uid) {
		return fmt.Errorf("user path %s owned by uid %d, expected %d", path, owner, uid)
	}
	return nil
}

// verifyUserPathChain checks that home and every path component under home up
// to target exists, is not a symlink, is a directory, and is owned by uid.
func verifyUserPathChain(home, target string, uid int) error {
	cleanHome := filepath.Clean(home)
	cleanTarget := filepath.Clean(target)
	if cleanHome == "" || !filepath.IsAbs(cleanHome) || !filepath.IsAbs(cleanTarget) {
		return fmt.Errorf("user paths must be absolute")
	}
	if err := verifyDirOwnedBy(cleanHome, uid); err != nil {
		return err
	}
	rel, err := filepath.Rel(cleanHome, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("quadlet dir %s escapes user home %s", cleanTarget, cleanHome)
	}
	if rel == "." {
		return nil
	}
	cur := cleanHome
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if err := verifyDirOwnedBy(cur, uid); err != nil {
			return err
		}
	}
	return nil
}

// ensureUserPathChain verifies home and creates any missing components under
// home up to target with mode 0o700 and ownership uid:gid (via fd-based Fchown).
func ensureUserPathChain(home, target string, uid, gid int) error {
	cleanHome := filepath.Clean(home)
	cleanTarget := filepath.Clean(target)
	if cleanHome == "" || !filepath.IsAbs(cleanHome) || !filepath.IsAbs(cleanTarget) {
		return fmt.Errorf("user paths must be absolute")
	}
	if err := verifyDirOwnedBy(cleanHome, uid); err != nil {
		return err
	}
	rel, err := filepath.Rel(cleanHome, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("quadlet dir %s escapes user home %s", cleanTarget, cleanHome)
	}
	if rel == "." {
		return nil
	}
	cur := cleanHome
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		err := verifyDirOwnedBy(cur, uid)
		if err == nil {
			continue
		}
		if !os.IsNotExist(err) {
			return err
		}
		if err := os.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
			return err
		}
		if os.Geteuid() == 0 && uid > 0 {
			fd, err := syscall.Open(cur, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
			if err != nil {
				return err
			}
			fchownErr := syscall.Fchown(fd, uid, gid)
			fchmodErr := syscall.Fchmod(fd, 0o700)
			closeErr := syscall.Close(fd)
			if fchownErr != nil {
				return fchownErr
			}
			if fchmodErr != nil {
				return fchmodErr
			}
			if closeErr != nil {
				return closeErr
			}
		}
		if err := verifyDirOwnedBy(cur, uid); err != nil {
			return err
		}
	}
	return nil
}

func (s *Scope) openQuadletRoot(create bool) (*os.Root, error) {
	if !s.System && os.Geteuid() == 0 {
		if create {
			if err := ensureUserPathChain(s.Home, s.QuadletDir, s.UID, s.GID); err != nil {
				return nil, err
			}
		} else {
			if err := verifyUserPathChain(s.Home, s.QuadletDir, s.UID); err != nil {
				return nil, err
			}
		}
	} else if create {
		dirMode := os.FileMode(0o700)
		if s.System {
			dirMode = 0o750
		}
		if err := os.MkdirAll(s.QuadletDir, dirMode); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(s.QuadletDir)
	if err != nil {
		return nil, err
	}
	if !s.System && os.Geteuid() == 0 {
		fi, err := root.Lstat(".")
		if err != nil {
			_ = root.Close()
			return nil, err
		}
		owner, err := statUID(fi)
		if err != nil || !fi.IsDir() || owner != uint32(s.UID) {
			_ = root.Close()
			return nil, fmt.Errorf("quadlet root ownership verification failed")
		}
	}
	return root, nil
}

// ---- Quadlet discovery -----------------------------------------------------

var kindService = map[string]struct{ kind, suffix string }{
	".container": {"container", ".service"},
	".pod":       {"pod", "-pod.service"},
	".network":   {"network", "-network.service"},
	".volume":    {"volume", "-volume.service"},
	".image":     {"image", "-image.service"},
	".build":     {"build", "-build.service"},
	".kube":      {"kube", ".service"},
}

func unitOf(name string) (kind, service string, ok bool) {
	ext := filepath.Ext(name)
	m, found := kindService[ext]
	if !found {
		return "", "", false
	}
	stem := strings.TrimSuffix(name, ext)
	if stem == "" {
		return "", "", false
	}
	return m.kind, stem + m.suffix, true
}

const (
	maxDiscoverDepth   = 8
	maxDiscoverEntries = 4096
)

type dirID struct {
	dev uint64
	ino uint64
}

type discoverNode struct {
	realDir string
	subdir  string
	depth   int
}

func fileDirID(fi os.FileInfo) (dirID, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return dirID{}, false
	}
	return dirID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

func verifyFileOwner(fi os.FileInfo, checkOwner bool, uid int) error {
	if !checkOwner {
		return nil
	}
	owner, err := statUID(fi)
	if err != nil {
		return err
	}
	if owner != uint32(uid) {
		return fmt.Errorf("path owned by uid %d, expected %d", owner, uid)
	}
	return nil
}

// resolveSubdir validates whether a directory entry (either a real directory or
// a symlink pointing to a directory) may be traversed during Quadlet discovery.
// Hidden directories (leading ".") and symlinked files are rejected. When
// checkOwner is true (rootful agent scanning a user scope), the resolved target
// directory must be owned by uid.
func resolveSubdir(parentRealDir, entryName string, lfi os.FileInfo, checkOwner bool, uid int) (string, os.FileInfo, bool) {
	if strings.HasPrefix(entryName, ".") {
		return "", nil, false
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		candidate := filepath.Join(parentRealDir, entryName)
		tfi, err := os.Stat(candidate)
		if err != nil || !tfi.IsDir() {
			return "", nil, false
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return "", nil, false
		}
		rfi, err := os.Lstat(resolved)
		if err != nil || !rfi.IsDir() || rfi.Mode()&os.ModeSymlink != 0 {
			return "", nil, false
		}
		if err := verifyFileOwner(rfi, checkOwner, uid); err != nil {
			return "", nil, false
		}
		return resolved, rfi, true
	}
	if lfi.IsDir() {
		if err := verifyFileOwner(lfi, checkOwner, uid); err != nil {
			return "", nil, false
		}
		return filepath.Join(parentRealDir, entryName), lfi, true
	}
	return "", nil, false
}

func readDirSorted(root *os.Root) ([]os.DirEntry, error) {
	dirFile, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dirFile.Close()
	entries, err := dirFile.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

func (s *Scope) openVerifiedDir(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	if !s.System && os.Geteuid() == 0 {
		fi, err := root.Lstat(".")
		if err != nil {
			_ = root.Close()
			return nil, err
		}
		if !fi.IsDir() || verifyFileOwner(fi, true, s.UID) != nil {
			_ = root.Close()
			return nil, fmt.Errorf("quadlet dir ownership verification failed")
		}
	}
	return root, nil
}

func (s *Scope) openUnitDir(name string, create bool) (*os.Root, error) {
	quadRoot, err := s.openQuadletRoot(create)
	if err != nil {
		return nil, err
	}
	if _, err := quadRoot.Lstat(name); err == nil {
		return quadRoot, nil
	} else if !os.IsNotExist(err) {
		_ = quadRoot.Close()
		return nil, err
	}

	units, err := s.discover()
	if err != nil {
		_ = quadRoot.Close()
		return nil, err
	}
	for _, u := range units {
		if u.Name == name && u.Subdir != "" {
			parentRoot, openErr := s.openVerifiedDir(filepath.Dir(u.Path))
			_ = quadRoot.Close()
			if openErr != nil {
				return nil, openErr
			}
			return parentRoot, nil
		}
	}
	return quadRoot, nil
}

func (s *Scope) discover() ([]api.Unit, error) {
	root, err := s.openQuadletRoot(false)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()

	rootInfo, err := root.Lstat(".")
	if err != nil {
		return nil, err
	}
	checkOwner := !s.System && os.Geteuid() == 0

	visited := map[dirID]bool{}
	if id, ok := fileDirID(rootInfo); ok {
		visited[id] = true
	}
	seenNames := map[string]bool{}
	var units []api.Unit

	queue := []discoverNode{{realDir: s.QuadletDir, subdir: "", depth: 0}}
	totalEntries := 0

	for len(queue) > 0 && totalEntries < maxDiscoverEntries {
		node := queue[0]
		queue = queue[1:]

		var (
			dirRoot *os.Root
			closeIt bool
		)
		if node.depth == 0 {
			dirRoot = root
		} else {
			var openErr error
			dirRoot, openErr = s.openVerifiedDir(node.realDir)
			if openErr != nil {
				continue
			}
			closeIt = true
		}

		entries, readErr := readDirSorted(dirRoot)
		if readErr != nil {
			if closeIt {
				_ = dirRoot.Close()
			}
			if node.depth == 0 {
				return nil, readErr
			}
			continue
		}

		for _, e := range entries {
			if totalEntries >= maxDiscoverEntries {
				break
			}
			totalEntries++

			name := e.Name()
			fi, lstatErr := dirRoot.Lstat(name)
			if lstatErr != nil {
				continue
			}

			if fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
				if node.depth < maxDiscoverDepth {
					if realSub, subInfo, ok := resolveSubdir(node.realDir, name, fi, checkOwner, s.UID); ok {
						if id, hasID := fileDirID(subInfo); hasID {
							if visited[id] {
								continue
							}
							visited[id] = true
						}
						nextSub := name
						if node.subdir != "" {
							nextSub = node.subdir + "/" + name
						}
						queue = append(queue, discoverNode{
							realDir: realSub,
							subdir:  nextSub,
							depth:   node.depth + 1,
						})
					}
				}
				continue
			}

			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				continue
			}
			if err := verifyFileOwner(fi, checkOwner, s.UID); err != nil {
				continue
			}
			if validUnitName(name) != nil {
				continue
			}
			kind, service, ok := unitOf(name)
			if !ok {
				continue
			}
			if seenNames[name] {
				continue
			}
			seenNames[name] = true
			units = append(units, api.Unit{
				Name:    name,
				Kind:    kind,
				Subdir:  node.subdir,
				Service: service,
				Path:    filepath.Join(node.realDir, name),
			})
		}

		if closeIt {
			_ = dirRoot.Close()
		}
	}

	sort.Slice(units, func(i, j int) bool { return units[i].Name < units[j].Name })
	return units, nil
}

// Units returns every Quadlet unit in the scope with its live systemd status.
func (s *Scope) Units(ctx context.Context) ([]api.Unit, error) {
	units, err := s.discover()
	if err != nil {
		return nil, err
	}
	if len(units) == 0 {
		return units, nil
	}
	services := make([]string, len(units))
	for i, u := range units {
		services[i] = u.Service
	}
	status, err := s.status(ctx, services)
	if err != nil {
		return nil, err
	}
	for i := range units {
		units[i].Status = status[units[i].Service]
	}
	return units, nil
}

// ---- systemd ---------------------------------------------------------------

// systemctl targets the scope's manager: the system manager for the system
// scope, or a user's `systemctl --user` run AS that user with their runtime
// dir. Running as the user (rather than `--machine`) needs no systemd-machined
// — which Ubuntu lacks — so it works on every distro.
func (s *Scope) systemctl(ctx context.Context, args ...string) (string, error) {
	if s.System {
		return run(ctx, "systemctl", args...)
	}
	return s.runAsUser(ctx, "systemctl", append([]string{"--user"}, args...)...)
}

// runAsUser runs a command as the scope's user with their session environment,
// so `systemctl --user` / `journalctl --user` connect to that user's manager
// socket directly. When running as root, the agent drops to the user's uid/gid.
func (s *Scope) runAsUser(ctx context.Context, name string, args ...string) (string, error) {
	return s.runAsUserWithStdin(ctx, nil, name, args...)
}

func (s *Scope) runAsUserWithStdin(ctx context.Context, stdin io.Reader, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if os.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uint32(s.UID), Gid: uint32(s.GID)},
		}
	}
	xdg := fmt.Sprintf("/run/user/%d", s.UID)
	cmd.Env = []string{
		"XDG_RUNTIME_DIR=" + xdg,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + xdg + "/bus",
		"HOME=" + s.Home,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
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
		return stdout.String(), fmt.Errorf("%s %s (uid %d): %s", name, strings.Join(args, " "), s.UID, msg)
	}
	return stdout.String(), nil
}

func (s *Scope) status(ctx context.Context, services []string) (map[string]api.Status, error) {
	args := append([]string{
		"show",
		"--property=Id,LoadState,ActiveState,SubState,UnitFileState,Result,ExecMainStatus,NRestarts",
		"--",
	}, services...)
	out, err := s.systemctl(ctx, args...)
	if err != nil {
		return nil, err
	}
	return parseShow(out), nil
}

// parseShow turns `systemctl show` output into a status per unit id. Pure so
// it is unit-testable without systemd.
func parseShow(out string) map[string]api.Status {
	result := map[string]api.Status{}
	for _, block := range strings.Split(strings.TrimSpace(out), "\n\n") {
		kv := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok {
				kv[k] = v
			}
		}
		id := kv["Id"]
		if id == "" {
			continue
		}
		exit, _ := strconv.Atoi(kv["ExecMainStatus"])
		restarts, _ := strconv.Atoi(kv["NRestarts"])
		result[id] = api.Status{
			Load: kv["LoadState"], Active: kv["ActiveState"], Sub: kv["SubState"],
			UnitFile: kv["UnitFileState"], Result: kv["Result"],
			ExitCode: exit, Restarts: restarts,
		}
	}
	return result
}

func (s *Scope) Action(ctx context.Context, service, action string) error {
	if !api.ValidAction(action) {
		return errValidation("unknown action %q", action)
	}
	if service == "" || strings.HasPrefix(service, "-") || strings.ContainsAny(service, "*?[/\\\r\n\x00") {
		return errValidation("invalid service name %q", service)
	}
	_, err := s.systemctl(ctx, action, "--", service)
	return err
}

func (s *Scope) DaemonReload(ctx context.Context) error {
	_, err := s.systemctl(ctx, "daemon-reload")
	return err
}

// ---- files -----------------------------------------------------------------

func (s *Scope) ReadFile(name string) ([]byte, error) {
	if err := validUnitName(name); err != nil {
		return nil, err
	}
	root, err := s.openUnitDir(name, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	checkOwner := !s.System && os.Geteuid() == 0

	fi, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing symlink or non-regular file %q", name)
	}
	if err := verifyFileOwner(fi, checkOwner, s.UID); err != nil {
		return nil, fmt.Errorf("refusing file %q: %w", name, err)
	}

	dirFile, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer dirFile.Close()

	fd, err := syscall.Openat(int(dirFile.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()

	fi, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file %q", name)
	}
	if err := verifyFileOwner(fi, checkOwner, s.UID); err != nil {
		return nil, fmt.Errorf("refusing file %q: %w", name, err)
	}
	return readLimited(f, maxQuadletReadBytes)
}

func randomTempName() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return ".rookery-agent-" + hex.EncodeToString(b[:]) + ".tmp", nil
}

// WriteFile writes a Quadlet file atomically with mode 0o600 inside a pinned
// directory root. If name already exists in a subdirectory of QuadletDir, it
// updates that file in place; brand-new unit names write to QuadletDir root.
// For a user scope when running as root, ownership is set on the open temp file
// descriptor (with s.UID and s.GID) before Close and Rename.
func (s *Scope) WriteFile(name string, data []byte) error {
	if err := validUnitName(name); err != nil {
		return err
	}
	root, err := s.openUnitDir(name, true)
	if err != nil {
		return err
	}
	defer root.Close()

	checkOwner := !s.System && os.Geteuid() == 0

	if fi, err := root.Lstat(name); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite symlink or non-regular file %q", name)
		}
		if err := verifyFileOwner(fi, checkOwner, s.UID); err != nil {
			return fmt.Errorf("refusing to overwrite file %q: %w", name, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	tmpName, err := randomTempName()
	if err != nil {
		return err
	}
	tmp, err := root.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = root.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if !s.System && os.Geteuid() == 0 && s.UID > 0 {
		if err := tmp.Chown(s.UID, s.GID); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if fi, err := root.Lstat(name); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite symlink or non-regular file %q", name)
		}
		if err := verifyFileOwner(fi, checkOwner, s.UID); err != nil {
			return fmt.Errorf("refusing to overwrite file %q: %w", name, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	if err := root.Rename(tmpName, name); err != nil {
		return err
	}
	renamed = true
	return nil
}

// Validate dry-runs content through this scope's own Quadlet generator.
// Semantics mirror quadlet.Validate: absent generator => Available=false,
// Valid=true; ExitError => Valid=false verdict; other exec error => returned error.
func (s *Scope) Validate(ctx context.Context, name string, content []byte) (api.ValidateResult, error) {
	if err := validUnitName(name); err != nil {
		return api.ValidateResult{}, err
	}
	gen := ""
	for _, p := range GeneratorCandidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0111 != 0 {
			gen = p
			break
		}
	}
	if gen == "" {
		return api.ValidateResult{Available: false, Valid: true, Output: "podman quadlet generator not found on this host; skipping validation"}, nil
	}
	dir, err := os.MkdirTemp("", "rookery-agent-validate-*")
	if err != nil {
		return api.ValidateResult{}, err
	}
	defer os.RemoveAll(dir)

	unitPath := filepath.Join(dir, name)
	f, err := os.OpenFile(unitPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return api.ValidateResult{}, err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return api.ValidateResult{}, err
	}
	if !s.System && os.Geteuid() == 0 {
		if err := f.Chown(s.UID, s.GID); err != nil {
			_ = f.Close()
			return api.ValidateResult{}, err
		}
	}
	if err := f.Close(); err != nil {
		return api.ValidateResult{}, err
	}
	if !s.System && os.Geteuid() == 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return api.ValidateResult{}, err
		}
		if err := os.Chown(dir, s.UID, s.GID); err != nil {
			return api.ValidateResult{}, err
		}
	}

	args := []string{"-dryrun"}
	if !s.System {
		args = append(args, "-user")
	}
	cmd := exec.CommandContext(ctx, gen, args...)
	if !s.System {
		if os.Geteuid() == 0 {
			cmd.SysProcAttr = &syscall.SysProcAttr{
				Credential: &syscall.Credential{Uid: uint32(s.UID), Gid: uint32(s.GID)},
			}
		}
		xdg := fmt.Sprintf("/run/user/%d", s.UID)
		cmd.Env = []string{
			"XDG_RUNTIME_DIR=" + xdg,
			"HOME=" + s.Home,
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"QUADLET_UNIT_DIRS=" + dir,
		}
	} else {
		cmd.Env = sanitizedEnv("QUADLET_UNIT_DIRS=" + dir)
	}
	outBuf := &limitedBuffer{limit: maxSubprocessOutputBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	err = cmd.Run()
	output := strings.TrimSpace(outBuf.String())
	res := api.ValidateResult{Available: true, Generator: gen, Output: output, Issues: parseAgentDiagnostics(name, output)}
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return res, err
		}
		res.Valid = false
		return res, nil
	}
	res.Valid = true
	return res, nil
}

func parseAgentDiagnostics(name, output string) []api.ValidationIssue {
	if name == "" || strings.TrimSpace(output) == "" {
		return nil
	}
	var out []api.ValidationIssue
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		trimLeft := strings.TrimLeft(raw, " \t")
		if strings.HasPrefix(trimLeft, "^") || strings.HasPrefix(trimLeft, "~") {
			continue
		}
		idx := strings.Index(line, name)
		if idx == -1 {
			continue
		}
		rest := line[idx+len(name):]
		if !strings.HasPrefix(rest, ":") {
			continue
		}
		rest = rest[1:]
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			continue
		}
		ln, col, msg, hasPos := parseAgentPosition(rest)
		if hasPos {
			if msg == "" {
				continue
			}
			out = append(out, api.ValidationIssue{Line: ln, Col: col, Message: msg})
			continue
		}
		if rest == "^" || strings.HasPrefix(rest, "^") {
			continue
		}
		out = append(out, api.ValidationIssue{Message: rest})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseAgentPosition(s string) (line, col int, msg string, ok bool) {
	firstColon := strings.Index(s, ":")
	if firstColon == -1 {
		return 0, 0, "", false
	}
	first := strings.TrimSpace(s[:firstColon])
	ln, err := strconv.Atoi(first)
	if err != nil {
		return 0, 0, "", false
	}
	remainder := strings.TrimLeft(s[firstColon+1:], " \t")
	secondColon := strings.Index(remainder, ":")
	if secondColon != -1 {
		second := strings.TrimSpace(remainder[:secondColon])
		if cn, err2 := strconv.Atoi(second); err2 == nil {
			msg = strings.TrimSpace(remainder[secondColon+1:])
			return ln, cn, msg, true
		}
	}
	msg = strings.TrimSpace(remainder)
	return ln, 0, msg, true
}

func (s *Scope) RemoveFile(name string) error {
	if err := validUnitName(name); err != nil {
		return err
	}
	root, err := s.openUnitDir(name, false)
	if err != nil {
		return err
	}
	defer root.Close()

	fi, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to remove symlink or non-regular file %q", name)
	}
	if err := verifyFileOwner(fi, !s.System && os.Geteuid() == 0, s.UID); err != nil {
		return fmt.Errorf("refusing to remove file %q: %w", name, err)
	}
	return root.Remove(name)
}

func clampLogLines(lines int) int {
	if lines <= 0 {
		return defaultLogLines
	}
	if lines > maxLogLines {
		return maxLogLines
	}
	return lines
}

func validSince(since string) error {
	if since == "" {
		return nil
	}
	if len(since) > 128 || strings.HasPrefix(since, "-") {
		return errValidation("invalid since parameter")
	}
	for _, r := range since {
		if r < 0x20 || r == 0x7f {
			return errValidation("invalid since parameter")
		}
	}
	return nil
}

// Logs returns the journal for a unit. For a user scope it filters the journal
// by the user's unit and uid, which the root agent can read.
func (s *Scope) Logs(ctx context.Context, name string, lines int, since string) (string, error) {
	if err := validUnitName(name); err != nil {
		return "", err
	}
	if err := validSince(since); err != nil {
		return "", err
	}
	_, service, _ := unitOf(name)
	lines = clampLogLines(lines)
	tail := []string{"--no-pager", "-n", strconv.Itoa(lines)}
	if since != "" {
		tail = append(tail, "--since="+since)
	}
	if s.System {
		return run(ctx, "journalctl", append([]string{"-u", service}, tail...)...)
	}
	return s.runAsUser(ctx, "journalctl", append([]string{"--user", "-u", service}, tail...)...)
}

func validUnitName(name string) error {
	if name == "" || strings.Contains(name, "..") {
		return errValidation("invalid unit name %q", name)
	}
	ext := filepath.Ext(name)
	if _, found := kindService[ext]; !found {
		return errValidation("not a quadlet file: %q", name)
	}
	stem := strings.TrimSuffix(name, ext)
	if !validUnitStemRe.MatchString(stem) {
		return errValidation("invalid unit name %q", name)
	}
	return nil
}

func validResourceName(kind, name string) error {
	switch kind {
	case "network", "volume", "image":
	default:
		return errValidation("unknown resource kind %q", kind)
	}
	if name == "" || len(name) > 512 {
		return errValidation("invalid resource name")
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, "?#\\") {
		return errValidation("invalid resource name")
	}
	for _, r := range name {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return errValidation("invalid resource name")
		}
	}
	if (kind == "network" || kind == "volume") && strings.Contains(name, "/") {
		return errValidation("invalid resource name")
	}
	return nil
}

// ---- podman (scope's own socket) -------------------------------------------

func (s *Scope) podGetRaw(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://d/v5.0.0/libpod"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.pod.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("podman GET %s: %s", path, resp.Status)
	}
	return readLimited(resp.Body, maxPodmanRespBytes)
}

func (s *Scope) podPostRaw(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://d/v5.0.0/libpod"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.pod.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("podman POST %s: %s: %s", path, resp.Status, bytes.TrimSpace(body))
	}
	return readLimited(resp.Body, maxPodmanRespBytes)
}

func (s *Scope) podDelete(ctx context.Context, path string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "http://d/v5.0.0/libpod"+path, nil)
	if err != nil {
		return err
	}
	resp, err := s.pod.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("podman DELETE %s: %s: %s", path, resp.Status, bytes.TrimSpace(body))
	}
	return nil
}

// InspectRaw returns the raw podman inspect JSON for a network/volume/image.
func (s *Scope) InspectRaw(ctx context.Context, kind, name string) ([]byte, error) {
	if err := validResourceName(kind, name); err != nil {
		return nil, err
	}
	escaped := url.PathEscape(name)
	switch kind {
	case "network":
		return s.podGetRaw(ctx, "/networks/"+escaped+"/json")
	case "volume":
		return s.podGetRaw(ctx, "/volumes/"+escaped+"/json")
	case "image":
		return s.podGetRaw(ctx, "/images/"+escaped+"/json")
	}
	return nil, errValidation("unknown resource kind %q", kind)
}

// DeleteResource removes a podman network, volume, or image from this scope's
// store.
func (s *Scope) DeleteResource(ctx context.Context, kind, name string) error {
	if err := validResourceName(kind, name); err != nil {
		return err
	}
	escaped := url.PathEscape(name)
	switch kind {
	case "network":
		return s.podDelete(ctx, "/networks/"+escaped)
	case "volume":
		return s.podDelete(ctx, "/volumes/"+escaped)
	case "image":
		return s.podDelete(ctx, "/images/"+escaped)
	}
	return errValidation("unknown resource kind %q", kind)
}

func (s *Scope) podGet(ctx context.Context, path string, out any) error {
	body, err := s.podGetRaw(ctx, path)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// Containers lists all containers in this scope's podman store, filling Health
// for running ones (inspected locally, no extra control-plane round trip).
func (s *Scope) Containers(ctx context.Context) ([]api.Container, error) {
	var out []api.Container
	if err := s.podGet(ctx, "/containers/json?all=true", &out); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].State != "running" {
			continue
		}
		if raw, err := s.podGetRaw(ctx, "/containers/"+url.PathEscape(out[i].ID)+"/json"); err == nil {
			out[i].Health = inspectHealth(raw)
		}
	}
	return out, nil
}

// Resources lists this scope's live podman networks, volumes, and images,
// tagging each managed when a .network/.volume unit in the scope owns it
// (matched by name, incl. Quadlet's "systemd-" prefix). The unit scan is
// file-only (no systemd), so it stays cheap.
func (s *Scope) Resources(ctx context.Context) ([]api.Resource, error) {
	managed := map[string]bool{}
	if units, err := s.discover(); err == nil {
		for _, u := range units {
			if u.Kind != "network" && u.Kind != "volume" {
				continue
			}
			base := strings.TrimSuffix(u.Name, "."+u.Kind)
			managed[u.Kind+":"+base] = true
			managed[u.Kind+":systemd-"+base] = true
		}
	}

	var nets []struct {
		Name    string `json:"name"`
		Driver  string `json:"driver"`
		Subnets []struct {
			Subnet string `json:"subnet"`
		} `json:"subnets"`
	}
	if err := s.podGet(ctx, "/networks/json", &nets); err != nil {
		return nil, err
	}

	var vols []struct {
		Name       string `json:"Name"`
		Driver     string `json:"Driver"`
		Mountpoint string `json:"Mountpoint"`
	}
	if err := s.podGet(ctx, "/volumes/json", &vols); err != nil {
		return nil, err
	}

	var imgs []struct {
		RepoTags []string `json:"RepoTags"`
		Size     int64    `json:"Size"`
	}
	if err := s.podGet(ctx, "/images/json", &imgs); err != nil {
		return nil, err
	}

	netNames := make([]string, len(nets))
	for i, n := range nets {
		netNames[i] = n.Name
	}
	usedNets, usedVols, usedImgs := s.resourceUsage(ctx, netNames)

	out := []api.Resource{}
	for _, n := range nets {
		detail := ""
		if len(n.Subnets) > 0 {
			detail = n.Subnets[0].Subnet
		}
		out = append(out, api.Resource{
			Kind: "network", Name: n.Name, Driver: n.Driver, Detail: detail,
			Managed: managed["network:"+n.Name], Used: usedNets[n.Name],
		})
	}
	for _, v := range vols {
		out = append(out, api.Resource{
			Kind: "volume", Name: v.Name, Driver: v.Driver, Detail: v.Mountpoint,
			Managed: managed["volume:"+v.Name], Used: usedVols[v.Name],
		})
	}
	for _, im := range imgs {
		name := imageName(im.RepoTags)
		if name == "" {
			continue // skip dangling/intermediate images
		}
		out = append(out, api.Resource{
			Kind: "image", Name: name, Detail: humanBytes(im.Size), Used: usedImgs[name],
		})
	}
	return out, nil
}

// resourceUsage flags which networks/volumes/images this scope's containers
// reference, so a resource row shows used vs unused without a per-row inspect:
// volumes from `system df` Links, images from container Image (a repo:tag),
// networks by inspecting each for attached containers. Best-effort.
func (s *Scope) resourceUsage(ctx context.Context, netNames []string) (nets, vols, imgs map[string]bool) {
	nets, vols, imgs = map[string]bool{}, map[string]bool{}, map[string]bool{}
	var df struct {
		Volumes []struct {
			VolumeName string `json:"VolumeName"`
			Links      int    `json:"Links"`
		} `json:"Volumes"`
	}
	if err := s.podGet(ctx, "/system/df", &df); err == nil {
		for _, v := range df.Volumes {
			if v.Links > 0 {
				vols[v.VolumeName] = true
			}
		}
	}
	var cs []struct {
		Image string `json:"Image"`
	}
	if err := s.podGet(ctx, "/containers/json?all=true", &cs); err == nil {
		for _, c := range cs {
			if c.Image != "" {
				imgs[c.Image] = true
			}
		}
	}
	for _, name := range netNames {
		var inspected struct {
			Containers map[string]any `json:"containers"`
		}
		if err := s.podGet(ctx, "/networks/"+url.PathEscape(name)+"/json", &inspected); err == nil && len(inspected.Containers) > 0 {
			nets[name] = true
		}
	}
	return nets, vols, imgs
}

// imageName picks an image's first real tag, or "" for a dangling image.
func imageName(repoTags []string) string {
	for _, t := range repoTags {
		if t != "" && t != "<none>:<none>" {
			return t
		}
	}
	return ""
}

// humanBytes renders a byte count like "1.4 GB".
func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

func inspectHealth(raw []byte) string {
	var obj map[string]any
	if bytesHasFirstNonSpace(raw, '[') {
		var list []map[string]any
		if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
			return ""
		}
		obj = list[0]
	} else if json.Unmarshal(raw, &obj) != nil {
		return ""
	}
	state, _ := obj["State"].(map[string]any)
	health, _ := state["Health"].(map[string]any)
	status, _ := health["Status"].(string)
	return status
}

func bytesHasFirstNonSpace(b []byte, c byte) bool {
	for _, x := range b {
		switch x {
		case ' ', '\t', '\n', '\r':
			continue
		}
		return x == c
	}
	return false
}

// Stats returns a resource sample per container. Podman >=5 wraps the report as
// {"Error":...,"Stats":[...]}; older versions returned a bare array.
func (s *Scope) Stats(ctx context.Context) ([]api.Stat, error) {
	body, err := s.podGetRaw(ctx, "/containers/stats?stream=false")
	if err != nil {
		return nil, err
	}
	var raw []map[string]any
	var wrap struct {
		Stats []map[string]any `json:"Stats"`
	}
	if json.Unmarshal(body, &wrap) == nil && wrap.Stats != nil {
		raw = wrap.Stats
	} else if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	out := []api.Stat{}
	for _, row := range raw {
		out = append(out, api.Stat{
			ID:       str(row, "ContainerID", "ID", "Id"),
			Name:     str(row, "Name"),
			CPUPct:   num(row, "CPU", "CPUPerc"),
			MemBytes: int64(num(row, "MemUsage", "MemUsageBytes")),
		})
	}
	return out, nil
}

// Summary fills a Scope wire record with podman version + container counts,
// leaving Error set (not fatal) if podman is unreachable.
func (s *Scope) Summary(ctx context.Context) api.Scope {
	sc := api.Scope{ID: s.ID, Label: s.ID, User: s.User, System: s.System}
	var raw struct {
		Version struct {
			Version string `json:"Version"`
		} `json:"version"`
		Store struct {
			ContainerStore struct {
				Number  int `json:"number"`
				Running int `json:"running"`
			} `json:"containerStore"`
		} `json:"store"`
	}
	if err := s.podGet(ctx, "/info", &raw); err != nil {
		sc.Error = err.Error()
		return sc
	}
	sc.PodmanVersion = raw.Version.Version
	sc.ContainersRunning = raw.Store.ContainerStore.Running
	sc.ContainersTotal = raw.Store.ContainerStore.Number
	return sc
}

func str(row map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := row[k].(string); ok {
			return v
		}
	}
	return ""
}

func num(row map[string]any, keys ...string) float64 {
	for _, k := range keys {
		switch x := row[k].(type) {
		case float64:
			return x
		case string:
			t := strings.TrimSpace(strings.TrimSuffix(x, "%"))
			if i := strings.IndexByte(t, '/'); i >= 0 {
				t = strings.TrimSpace(t[:i])
			}
			fields := strings.Fields(t)
			if len(fields) == 0 {
				return 0
			}
			f, _ := strconv.ParseFloat(fields[0], 64)
			if len(fields) > 1 {
				switch strings.ToUpper(strings.TrimSuffix(fields[1], "B")) {
				case "K", "KI":
					f *= 1024
				case "M", "MI":
					f *= 1024 * 1024
				case "G", "GI":
					f *= 1024 * 1024 * 1024
				}
			}
			return f
		}
	}
	return 0
}
