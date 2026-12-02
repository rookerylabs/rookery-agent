package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	api "github.com/rookerylabs/rookery-agent-api"
)

const (
	meshProbeTimeout   = 2 * time.Second
	maxMeshRespBytes   = 2 << 20 // 2 MiB cap on mesh status JSON
	zerotierTokenPath  = "/var/lib/zerotier-one/authtoken.secret"
	zerotierNetworkURL = "http://127.0.0.1:9993/network"
)

// detectMesh probes the host for active overlay mesh networks (Tailscale /
// Headscale, NetBird, ZeroTier) concurrently with a tight timeout. Missing
// binaries, down daemons, or parse failures are silently ignored so /v1/scopes
// never fails.
func detectMesh(ctx context.Context) []api.MeshStatus {
	probeCtx, cancel := context.WithTimeout(ctx, meshProbeTimeout)
	defer cancel()

	var (
		wg  sync.WaitGroup
		ts  *api.MeshStatus
		nb  *api.MeshStatus
		zts []api.MeshStatus
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		if m, ok := probeTailscale(probeCtx); ok {
			ts = &m
		}
	}()
	go func() {
		defer wg.Done()
		if m, ok := probeNetBird(probeCtx); ok {
			nb = &m
		}
	}()
	go func() {
		defer wg.Done()
		zts = probeZeroTier(probeCtx)
	}()
	wg.Wait()

	var out []api.MeshStatus
	if ts != nil {
		out = append(out, *ts)
	}
	if nb != nil {
		out = append(out, *nb)
	}
	out = append(out, zts...)
	return out
}

func runMeshCmd(ctx context.Context, bin string, args ...string) ([]byte, bool) {
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, false
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = sanitizedEnv()
	stdout := &limitedBuffer{limit: maxMeshRespBytes}
	cmd.Stdout = stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.buf.Bytes(), true
}

func probeTailscale(ctx context.Context) (api.MeshStatus, bool) {
	out, ok := runMeshCmd(ctx, "tailscale", "status", "--json")
	if !ok {
		return api.MeshStatus{}, false
	}
	st, valid := parseTailscaleStatus(out)
	if !valid {
		return api.MeshStatus{}, false
	}
	// Some Tailscale versions omit ControlURL from `status --json` and expose
	// it only in `debug prefs`. Best-effort enrichment when empty.
	if st.ControlURL == "" {
		if prefsOut, ok := runMeshCmd(ctx, "tailscale", "debug", "prefs"); ok {
			var prefs struct {
				ControlURL string `json:"ControlURL"`
			}
			if json.Unmarshal(prefsOut, &prefs) == nil && strings.TrimSpace(prefs.ControlURL) != "" {
				st.ControlURL = strings.TrimSpace(prefs.ControlURL)
				st.Provider = tailscaleProvider(st.ControlURL)
			}
		}
	}
	return st, true
}

func probeNetBird(ctx context.Context) (api.MeshStatus, bool) {
	out, ok := runMeshCmd(ctx, "netbird", "status", "--json")
	if !ok {
		return api.MeshStatus{}, false
	}
	return parseNetBirdStatus(out)
}

func probeZeroTier(ctx context.Context) []api.MeshStatus {
	if out, ok := runMeshCmd(ctx, "zerotier-cli", "-j", "listnetworks"); ok {
		if nets := parseZeroTierNetworks(out); len(nets) > 0 {
			return nets
		}
	}
	tokBytes, err := os.ReadFile(zerotierTokenPath)
	if err != nil {
		return nil
	}
	token := strings.TrimSpace(string(tokBytes))
	if token == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, zerotierNetworkURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("X-ZT1-Auth", token)
	client := &http.Client{
		Timeout: meshProbeTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	body, err := readLimited(resp.Body, maxMeshRespBytes)
	if err != nil {
		return nil
	}
	return parseZeroTierNetworks(body)
}

func tailscaleProvider(controlURL string) string {
	trimmed := strings.TrimSpace(controlURL)
	if trimmed == "" {
		return "tailscale"
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "headscale"
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "tailscale"
	}
	if host == "tailscale.com" || strings.HasSuffix(host, ".tailscale.com") {
		return "tailscale"
	}
	return "headscale"
}

func stripCIDR(addr string) string {
	addr = strings.TrimSpace(addr)
	if ip, _, ok := strings.Cut(addr, "/"); ok {
		return strings.TrimSpace(ip)
	}
	return addr
}

func firstIPv4OrFirst(addrs []string) string {
	first := ""
	for _, raw := range addrs {
		ip := stripCIDR(raw)
		if ip == "" {
			continue
		}
		if first == "" {
			first = ip
		}
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
			return ip
		}
	}
	return first
}

// parseTailscaleStatus parses `tailscale status --json` into a MeshStatus,
// classifying custom ControlURLs (not *.tailscale.com) as "headscale".
func parseTailscaleStatus(data []byte) (api.MeshStatus, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return api.MeshStatus{}, false
	}
	var raw struct {
		BackendState   string `json:"BackendState"`
		ControlURL     string `json:"ControlURL"`
		CurrentTailnet *struct {
			Name           string `json:"Name"`
			MagicDNSSuffix string `json:"MagicDNSSuffix"`
			ControlURL     string `json:"ControlURL"`
		} `json:"CurrentTailnet"`
		Self *struct {
			HostName     string   `json:"HostName"`
			DNSName      string   `json:"DNSName"`
			TailscaleIPs []string `json:"TailscaleIPs"`
		} `json:"Self"`
		Peer map[string]struct {
			Online bool `json:"Online"`
		} `json:"Peer"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return api.MeshStatus{}, false
	}
	if raw.BackendState == "" && raw.Self == nil {
		return api.MeshStatus{}, false
	}

	controlURL := strings.TrimSpace(raw.ControlURL)
	networkID := ""
	if raw.CurrentTailnet != nil {
		if controlURL == "" {
			controlURL = strings.TrimSpace(raw.CurrentTailnet.ControlURL)
		}
		networkID = strings.TrimSpace(raw.CurrentTailnet.Name)
	}

	selfIP := ""
	selfName := ""
	if raw.Self != nil {
		selfIP = firstIPv4OrFirst(raw.Self.TailscaleIPs)
		selfName = strings.TrimSuffix(strings.TrimSpace(raw.Self.DNSName), ".")
		if selfName == "" {
			selfName = strings.TrimSpace(raw.Self.HostName)
		}
	}

	onlinePeers := 0
	for _, p := range raw.Peer {
		if p.Online {
			onlinePeers++
		}
	}

	return api.MeshStatus{
		Provider:   tailscaleProvider(controlURL),
		Connected:  raw.BackendState == "Running",
		SelfIP:     selfIP,
		SelfName:   selfName,
		ControlURL: controlURL,
		NetworkID:  networkID,
		Peers:      onlinePeers,
	}, true
}

// parseNetBirdStatus parses `netbird status --json` into a MeshStatus.
func parseNetBirdStatus(data []byte) (api.MeshStatus, bool) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return api.MeshStatus{}, false
	}
	var raw struct {
		NetBirdIP  string `json:"netbirdIp"`
		FQDN       string `json:"fqdn"`
		Management struct {
			URL       string `json:"url"`
			Connected bool   `json:"connected"`
		} `json:"management"`
		Peers struct {
			Total     int `json:"total"`
			Connected int `json:"connected"`
			Details   []struct {
				Status string `json:"status"`
			} `json:"details"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return api.MeshStatus{}, false
	}
	selfIP := stripCIDR(raw.NetBirdIP)
	selfName := strings.TrimSuffix(strings.TrimSpace(raw.FQDN), ".")
	controlURL := strings.TrimSpace(raw.Management.URL)
	if selfIP == "" && selfName == "" && controlURL == "" && !raw.Management.Connected {
		return api.MeshStatus{}, false
	}

	peers := raw.Peers.Connected
	if peers == 0 && len(raw.Peers.Details) > 0 {
		for _, d := range raw.Peers.Details {
			if strings.EqualFold(strings.TrimSpace(d.Status), "connected") {
				peers++
			}
		}
	}

	return api.MeshStatus{
		Provider:   "netbird",
		Connected:  raw.Management.Connected,
		SelfIP:     selfIP,
		SelfName:   selfName,
		ControlURL: controlURL,
		Peers:      peers,
	}, true
}

// parseZeroTierNetworks parses `zerotier-cli -j listnetworks` or
// `GET http://127.0.0.1:9993/network` JSON into MeshStatus entries.
func parseZeroTierNetworks(data []byte) []api.MeshStatus {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var raw []struct {
		ID                string   `json:"id"`
		NWID              string   `json:"nwid"`
		Name              string   `json:"name"`
		Status            string   `json:"status"`
		AssignedAddresses []string `json:"assignedAddresses"`
	}
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil
	}
	var out []api.MeshStatus
	for _, n := range raw {
		netID := strings.TrimSpace(n.ID)
		if netID == "" {
			netID = strings.TrimSpace(n.NWID)
		}
		if netID == "" && n.Status == "" {
			continue
		}
		out = append(out, api.MeshStatus{
			Provider:  "zerotier",
			Connected: strings.EqualFold(strings.TrimSpace(n.Status), "OK"),
			SelfIP:    firstIPv4OrFirst(n.AssignedAddresses),
			SelfName:  strings.TrimSpace(n.Name),
			NetworkID: netID,
		})
	}
	return out
}
