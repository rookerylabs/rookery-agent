package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	api "github.com/rookerylabs/rookery-agent-api"
)

// Scope is the single systemd session + podman socket this agent speaks for.
// System == true drives the system manager (rootful); otherwise the caller's
// own --user session. There is exactly one Scope per agent process — that is
// the whole point: no cross-user reach, no --machine hops.
type Scope struct {
	System     bool
	User       string // informational label; the agent runs AS this user
	Host       string
	QuadletDir string // e.g. ~/.config/containers/systemd
	sock       string // podman socket path
	pod        *http.Client
}

// NewScope wires a scope to its podman socket.
func NewScope(system bool, user, host, quadletDir, sock string) *Scope {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}
	return &Scope{
		System: system, User: user, Host: host, QuadletDir: quadletDir, sock: sock,
		pod: &http.Client{Timeout: 10 * time.Second, Transport: transport},
	}
}

// ---- Quadlet discovery -----------------------------------------------------

// kindService maps a Quadlet file extension to its kind and the systemd
// service naming rule. Mirrors podman's quadlet generator conventions.
var kindService = map[string]struct {
	kind   string
	suffix string // replaces the extension to form the .service name
}{
	".container": {"container", ".service"},
	".pod":       {"pod", "-pod.service"},
	".network":   {"network", "-network.service"},
	".volume":    {"volume", "-volume.service"},
	".image":     {"image", "-image.service"},
	".build":     {"build", "-build.service"},
	".kube":      {"kube", ".service"},
}

// unitOf turns a quadlet file name into (kind, serviceName), or ok=false if
// the extension is not a Quadlet type.
func unitOf(name string) (kind, service string, ok bool) {
	ext := filepath.Ext(name)
	m, found := kindService[ext]
	if !found {
		return "", "", false
	}
	return m.kind, strings.TrimSuffix(name, ext) + m.suffix, true
}

// discover lists Quadlet unit files in the scope's dir (no status yet).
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

// Units returns every Quadlet unit with its live systemd status attached.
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

// systemctl prefixes --user for a user scope, nothing for the system scope.
func (s *Scope) systemctl(ctx context.Context, args ...string) (string, error) {
	full := args
	if !s.System {
		full = append([]string{"--user"}, args...)
	}
	return run(ctx, "systemctl", full...)
}

// status fetches state for many units in one `systemctl show`. systemctl
// preserves argument order and separates units with a blank line.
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

// parseShow turns `systemctl show` output into a status per unit id. systemctl
// separates units with a blank line and emits key=value lines; unknown or
// empty fields simply stay zero. Pure so it is unit-testable without systemd.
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

// Action runs a lifecycle verb against one service in this scope.
func (s *Scope) Action(ctx context.Context, service, action string) error {
	if !api.ValidAction(action) {
		return fmt.Errorf("unknown action %q", action)
	}
	_, err := s.systemctl(ctx, action, service)
	return err
}

// DaemonReload re-runs the Quadlet generator for this scope.
func (s *Scope) DaemonReload(ctx context.Context) error {
	_, err := s.systemctl(ctx, "daemon-reload")
	return err
}

// ---- podman (own socket) ---------------------------------------------------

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

func (s *Scope) podGet(ctx context.Context, path string, out any) error {
	body, err := s.podGetRaw(ctx, path)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

// Containers lists all containers in this scope's podman store, filling
// Health for running ones. The inspect calls happen here, on the same host as
// podman, so the control plane gets health in the single /v1/containers
// response rather than N round trips.
func (s *Scope) Containers(ctx context.Context) ([]api.Container, error) {
	var out []api.Container
	if err := s.podGet(ctx, "/containers/json?all=true", &out); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].State != "running" {
			continue // healthchecks only report on running containers
		}
		if raw, err := s.podGetRaw(ctx, "/containers/"+out[i].ID+"/json"); err == nil {
			out[i].Health = inspectHealth(raw)
		}
	}
	return out, nil
}

// inspectHealth pulls State.Health.Status out of a container inspect, or "" if
// the container has no healthcheck. Accepts both the bare-object and
// single-element-array inspect shapes podman has used.
func inspectHealth(raw []byte) string {
	var obj map[string]any
	if bytesTrimSpaceHasPrefix(raw, '[') {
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

func bytesTrimSpaceHasPrefix(b []byte, c byte) bool {
	for _, x := range b {
		switch x {
		case ' ', '\t', '\n', '\r':
			continue
		}
		return x == c
	}
	return false
}

// ReadFile returns the raw contents of a Quadlet file in this scope's dir.
func (s *Scope) ReadFile(name string) ([]byte, error) {
	if err := validUnitName(name); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(s.QuadletDir, name))
}

// WriteFile writes a Quadlet file atomically (temp + rename) so the generator
// never sees a half-written unit. The caller runs DaemonReload afterward.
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
	return os.Rename(tmpName, filepath.Join(s.QuadletDir, name))
}

// RemoveFile deletes a Quadlet file from this scope's dir.
func (s *Scope) RemoveFile(name string) error {
	if err := validUnitName(name); err != nil {
		return err
	}
	return os.Remove(filepath.Join(s.QuadletDir, name))
}

// Logs returns the journal for a unit. lines caps the tail; since is an
// optional journalctl time expression.
func (s *Scope) Logs(ctx context.Context, name string, lines int, since string) (string, error) {
	_, service, ok := unitOf(name)
	if !ok {
		return "", fmt.Errorf("not a quadlet unit: %q", name)
	}
	if lines <= 0 {
		lines = 200
	}
	args := []string{"-u", service, "--no-pager", "-n", strconv.Itoa(lines)}
	if since != "" {
		args = append(args, "--since", since)
	}
	if !s.System {
		args = append([]string{"--user"}, args...)
	}
	return run(ctx, "journalctl", args...)
}

// validUnitName rejects anything that isn't a bare Quadlet file name, so a
// path can't escape the scope's directory.
func validUnitName(name string) error {
	if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return fmt.Errorf("invalid unit name %q", name)
	}
	if _, _, ok := unitOf(name); !ok {
		return fmt.Errorf("not a quadlet file: %q", name)
	}
	return nil
}

// Stats returns a single (non-streaming) resource sample per container.
// Podman ≥5 wraps the report as {"Error":...,"Stats":[...]}; older versions
// returned a bare array — accept both.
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

// Info reports podman version + container counts alongside the scope label.
func (s *Scope) Info(ctx context.Context) (api.Info, error) {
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
	info := api.Info{
		User: s.User, System: s.System, Host: s.Host,
		AgentVersion: agentVersion, WireVersion: api.Version,
	}
	if s.System {
		info.Scope = "system"
	} else {
		info.Scope = "user:" + s.User
	}
	if err := s.podGet(ctx, "/info", &raw); err != nil {
		return info, err
	}
	info.PodmanVersion = raw.Version.Version
	info.ContainersRunning = raw.Store.ContainerStore.Running
	info.ContainersTotal = raw.Store.ContainerStore.Number
	return info, nil
}

// str returns the first present string value among keys.
func str(row map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := row[k].(string); ok {
			return v
		}
	}
	return ""
}

// num returns the first parseable numeric value among keys. Podman reports
// some numbers as floats and some as strings like "1.2%" or "10MiB / 2GiB".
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
