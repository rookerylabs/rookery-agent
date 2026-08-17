package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	api "github.com/rookerylabs/rookery-agent-api"
)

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
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	return &Scope{
		ID: id, User: user, System: system, UID: uid, GID: gid, Home: home,
		QuadletDir: quadletDir, sock: sock,
		pod: &http.Client{Timeout: 10 * time.Second, Transport: transport},
	}
}

// Host is every scope the agent serves, keyed by Scope.ID.
type Host struct {
	scopes map[string]*Scope
	order  []string
}

func (h *Host) add(s *Scope) {
	h.scopes[s.ID] = s
	h.order = append(h.order, s.ID)
}

// Get returns the scope for an ID, or nil.
func (h *Host) Get(id string) *Scope { return h.scopes[id] }

// discoverScopes enumerates the host's scopes. As root: the system scope plus
// every human user (uid ≥ 1000) with a Quadlet tree — that user's rootless
// session. As non-root: only this process's own scope, so a user can still run
// an agent for just themselves.
func discoverScopes(systemQuadlet, systemSock string) *Host {
	h := &Host{scopes: map[string]*Scope{}}
	if os.Geteuid() != 0 {
		u, _ := user.Current()
		home, _ := os.UserHomeDir()
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		h.add(newScope(u.Username, u.Username, false, uid, gid, home,
			filepath.Join(home, ".config", "containers", "systemd"),
			userSock(uid)))
		return h
	}
	h.add(newScope(api.SystemScopeID, "", true, 0, 0, "/root", systemQuadlet, systemSock))
	for _, u := range quadletUsers() {
		uid, err := strconv.Atoi(u.Uid)
		if err != nil {
			continue
		}
		gid, _ := strconv.Atoi(u.Gid)
		h.add(newScope(u.Username, u.Username, false, uid, gid, u.HomeDir,
			filepath.Join(u.HomeDir, ".config", "containers", "systemd"),
			userSock(uid)))
	}
	return h
}

func userSock(uid int) string {
	return fmt.Sprintf("/run/user/%d/podman/podman.sock", uid)
}

// quadletUsers scans /etc/passwd for human accounts (uid 1000–60000) whose
// home has a ~/.config/containers/systemd tree — i.e. someone running rootless
// Quadlets. Mirrors the control plane's own user discovery.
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
		uid, err := strconv.Atoi(f[2])
		if err != nil || uid < 1000 || uid > 60000 {
			continue
		}
		home := f[5]
		if _, err := os.Stat(filepath.Join(home, ".config", "containers", "systemd")); err != nil {
			continue
		}
		out = append(out, &user.User{Uid: f[2], Gid: f[3], Username: f[0], HomeDir: home})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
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
	return m.kind, strings.TrimSuffix(name, ext) + m.suffix, true
}

func (s *Scope) discover() ([]api.Unit, error) {
	entries, err := os.ReadDir(s.QuadletDir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var units []api.Unit
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		kind, service, ok := unitOf(e.Name())
		if !ok {
			continue
		}
		units = append(units, api.Unit{
			Name: e.Name(), Kind: kind, Service: service,
			Path: filepath.Join(s.QuadletDir, e.Name()),
		})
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
// socket directly. The agent is root, so it can drop to the user's uid/gid.
func (s *Scope) runAsUser(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(s.UID), Gid: uint32(s.GID)},
	}
	xdg := fmt.Sprintf("/run/user/%d", s.UID)
	cmd.Env = []string{
		"XDG_RUNTIME_DIR=" + xdg,
		"DBUS_SESSION_BUS_ADDRESS=unix:path=" + xdg + "/bus",
		"HOME=" + s.Home,
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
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
		return fmt.Errorf("unknown action %q", action)
	}
	_, err := s.systemctl(ctx, action, service)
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
	return os.ReadFile(filepath.Join(s.QuadletDir, name))
}

// WriteFile writes a Quadlet file atomically. For a user scope the agent runs
// as root, so it chowns the file to that user — the user's generator and
// podman must own their units.
func (s *Scope) WriteFile(name string, data []byte) error {
	if err := validUnitName(name); err != nil {
		return err
	}
	if err := os.MkdirAll(s.QuadletDir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.QuadletDir, ".rookery-agent-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	dst := filepath.Join(s.QuadletDir, name)
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	if !s.System && s.UID > 0 {
		_ = os.Chown(dst, s.UID, s.UID)
	}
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
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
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
	if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
		return api.ValidateResult{}, err
	}
	args := []string{"-dryrun"}
	if !s.System {
		args = append(args, "-user")
	}
	cmd := exec.CommandContext(ctx, gen, args...)
	cmd.Env = append(os.Environ(), "QUADLET_UNIT_DIRS="+dir)
	out, err := cmd.CombinedOutput()
	output := strings.TrimSpace(string(out))
	res := api.ValidateResult{Available: true, Generator: gen, Output: output, Issues: parseAgentDiagnostics(name, output)}
	if err != nil {
		if _, isExit := err.(*exec.ExitError); !isExit {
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
	return os.Remove(filepath.Join(s.QuadletDir, name))
}

// Logs returns the journal for a unit. For a user scope it filters the journal
// by the user's unit and uid, which the root agent can read.
func (s *Scope) Logs(ctx context.Context, name string, lines int, since string) (string, error) {
	_, service, ok := unitOf(name)
	if !ok {
		return "", fmt.Errorf("not a quadlet unit: %q", name)
	}
	if lines <= 0 {
		lines = 200
	}
	tail := []string{"--no-pager", "-n", strconv.Itoa(lines)}
	if since != "" {
		tail = append(tail, "--since", since)
	}
	if s.System {
		return run(ctx, "journalctl", append([]string{"-u", service}, tail...)...)
	}
	return s.runAsUser(ctx, "journalctl", append([]string{"--user", "-u", service}, tail...)...)
}

func validUnitName(name string) error {
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return fmt.Errorf("invalid unit name %q", name)
	}
	if _, _, ok := unitOf(name); !ok {
		return fmt.Errorf("not a quadlet file: %q", name)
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
	return io.ReadAll(resp.Body)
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
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("podman DELETE %s: %s: %s", path, resp.Status, bytes.TrimSpace(body))
	}
	return nil
}

// InspectRaw returns the raw podman inspect JSON for a network/volume/image.
func (s *Scope) InspectRaw(ctx context.Context, kind, name string) ([]byte, error) {
	switch kind {
	case "network":
		return s.podGetRaw(ctx, "/networks/"+name+"/json")
	case "volume":
		return s.podGetRaw(ctx, "/volumes/"+name+"/json")
	case "image":
		return s.podGetRaw(ctx, "/images/"+name+"/json")
	}
	return nil, fmt.Errorf("unknown resource kind %q", kind)
}

// DeleteResource removes a podman network, volume, or image from this scope's
// store. The image name may carry slashes (a repo path), which podman's greedy
// route accepts unescaped.
func (s *Scope) DeleteResource(ctx context.Context, kind, name string) error {
	switch kind {
	case "network":
		return s.podDelete(ctx, "/networks/"+name)
	case "volume":
		return s.podDelete(ctx, "/volumes/"+name)
	case "image":
		return s.podDelete(ctx, "/images/"+name)
	}
	return fmt.Errorf("unknown resource kind %q", kind)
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
		if raw, err := s.podGetRaw(ctx, "/containers/"+out[i].ID+"/json"); err == nil {
			out[i].Health = inspectHealth(raw)
		}
	}
	return out, nil
}

// Resources lists this scope's live podman networks and volumes, tagging each
// managed when a .network/.volume unit in the scope owns it (matched by name,
// incl. Quadlet's "systemd-" prefix). The unit scan is file-only (no systemd),
// so it stays cheap. ponytail: name heuristic; misses explicit NetworkName=.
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
	out := []api.Resource{}
	usedNets, usedVols, usedImgs := s.resourceUsage(ctx)
	var nets []struct {
		Name    string `json:"name"`
		Driver  string `json:"driver"`
		Subnets []struct {
			Subnet string `json:"subnet"`
		} `json:"subnets"`
	}
	if err := s.podGet(ctx, "/networks/json", &nets); err == nil {
		for _, n := range nets {
			detail := ""
			if len(n.Subnets) > 0 {
				detail = n.Subnets[0].Subnet
			}
			out = append(out, api.Resource{Kind: "network", Name: n.Name, Driver: n.Driver, Detail: detail, Managed: managed["network:"+n.Name], Used: usedNets[n.Name]})
		}
	}
	var vols []struct {
		Name       string `json:"Name"`
		Driver     string `json:"Driver"`
		Mountpoint string `json:"Mountpoint"`
	}
	if err := s.podGet(ctx, "/volumes/json", &vols); err == nil {
		for _, v := range vols {
			out = append(out, api.Resource{Kind: "volume", Name: v.Name, Driver: v.Driver, Detail: v.Mountpoint, Managed: managed["volume:"+v.Name], Used: usedVols[v.Name]})
		}
	}
	var imgs []struct {
		RepoTags []string `json:"RepoTags"`
		Size     int64    `json:"Size"`
	}
	if err := s.podGet(ctx, "/images/json", &imgs); err == nil {
		for _, im := range imgs {
			name := imageName(im.RepoTags)
			if name == "" {
				continue // skip dangling/intermediate images
			}
			out = append(out, api.Resource{Kind: "image", Name: name, Detail: humanBytes(im.Size), Used: usedImgs[name]})
		}
	}
	return out, nil
}

// resourceUsage flags which networks/volumes/images this scope's containers
// reference, so a resource row shows used vs unused without a per-row inspect:
// volumes from `system df` Links, images from container Image (a repo:tag),
// networks by inspecting each for attached containers. Best-effort.
func (s *Scope) resourceUsage(ctx context.Context) (nets, vols, imgs map[string]bool) {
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
	var nl []struct {
		Name string `json:"name"`
	}
	if err := s.podGet(ctx, "/networks/json", &nl); err == nil {
		for _, n := range nl {
			var inspected struct {
				Containers map[string]any `json:"containers"`
			}
			if err := s.podGet(ctx, "/networks/"+n.Name+"/json", &inspected); err == nil && len(inspected.Containers) > 0 {
				nets[n.Name] = true
			}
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

// Stats returns a resource sample per container. Podman ≥5 wraps the report as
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
