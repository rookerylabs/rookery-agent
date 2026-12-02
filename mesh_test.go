package main

import "testing"

func TestParseTailscaleAndHeadscaleStatus(t *testing.T) {
	t.Run("tailscale running", func(t *testing.T) {
		raw := `{
			"BackendState": "Running",
			"ControlURL": "https://controlplane.tailscale.com",
			"CurrentTailnet": {"Name": "example.com", "MagicDNSSuffix": "tail123.ts.net"},
			"Self": {
				"HostName": "apollo",
				"DNSName": "apollo.tail123.ts.net.",
				"TailscaleIPs": ["fd7a:115c:a1e0::1", "100.64.0.10"]
			},
			"Peer": {
				"k1": {"Online": true},
				"k2": {"Online": false},
				"k3": {"Online": true}
			}
		}`
		got, ok := parseTailscaleStatus([]byte(raw))
		if !ok {
			t.Fatalf("parseTailscaleStatus returned ok=false")
		}
		if got.Provider != "tailscale" || !got.Connected || got.SelfIP != "100.64.0.10" ||
			got.SelfName != "apollo.tail123.ts.net" || got.Peers != 2 || got.NetworkID != "example.com" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("headscale custom control URL", func(t *testing.T) {
		raw := `{
			"BackendState": "Running",
			"ControlURL": "https://headscale.internal.example.org",
			"CurrentTailnet": {"Name": "homelab"},
			"Self": {
				"DNSName": "node1.homelab.local.",
				"TailscaleIPs": ["100.64.1.5"]
			},
			"Peer": {
				"p1": {"Online": true}
			}
		}`
		got, ok := parseTailscaleStatus([]byte(raw))
		if !ok {
			t.Fatalf("parseTailscaleStatus returned ok=false")
		}
		if got.Provider != "headscale" || !got.Connected || got.SelfIP != "100.64.1.5" ||
			got.SelfName != "node1.homelab.local" || got.ControlURL != "https://headscale.internal.example.org" || got.Peers != 1 {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("headscale via CurrentTailnet ControlURL and stopped state", func(t *testing.T) {
		raw := `{
			"BackendState": "Stopped",
			"CurrentTailnet": {"Name": "lab", "ControlURL": "https://hs.tailscale.com.evil.example"},
			"Self": {"HostName": "edge", "TailscaleIPs": ["100.64.9.9"]}
		}`
		got, ok := parseTailscaleStatus([]byte(raw))
		if !ok {
			t.Fatalf("parseTailscaleStatus returned ok=false")
		}
		if got.Provider != "headscale" || got.Connected || got.SelfName != "edge" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		if _, ok := parseTailscaleStatus([]byte("not json")); ok {
			t.Errorf("expected ok=false for invalid JSON")
		}
		if _, ok := parseTailscaleStatus([]byte("{}")); ok {
			t.Errorf("expected ok=false for empty object")
		}
	})
}

func TestParseNetBirdStatus(t *testing.T) {
	t.Run("connected with peer count", func(t *testing.T) {
		raw := `{
			"netbirdIp": "100.77.0.12/16",
			"fqdn": "apollo.netbird.selfhosted.",
			"management": {
				"url": "https://netbird.example.com:443",
				"connected": true
			},
			"peers": {
				"total": 4,
				"connected": 3
			}
		}`
		got, ok := parseNetBirdStatus([]byte(raw))
		if !ok {
			t.Fatalf("parseNetBirdStatus returned ok=false")
		}
		if got.Provider != "netbird" || !got.Connected || got.SelfIP != "100.77.0.12" ||
			got.SelfName != "apollo.netbird.selfhosted" || got.ControlURL != "https://netbird.example.com:443" || got.Peers != 3 {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("fallback to peer details count", func(t *testing.T) {
		raw := `{
			"netbirdIp": "100.77.0.20/16",
			"fqdn": "worker.nb.local",
			"management": {"url": "https://api.netbird.io", "connected": false},
			"peers": {
				"details": [
					{"status": "Connected"},
					{"status": "Disconnected"},
					{"status": "connected"}
				]
			}
		}`
		got, ok := parseNetBirdStatus([]byte(raw))
		if !ok {
			t.Fatalf("parseNetBirdStatus returned ok=false")
		}
		if got.Connected || got.Peers != 2 {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("invalid or empty", func(t *testing.T) {
		if _, ok := parseNetBirdStatus([]byte("")); ok {
			t.Errorf("expected ok=false for empty input")
		}
		if _, ok := parseNetBirdStatus([]byte("{}")); ok {
			t.Errorf("expected ok=false for empty object")
		}
	})
}

func TestParseZeroTierNetworks(t *testing.T) {
	raw := `[
		{
			"id": "8056c2e21c000001",
			"name": "homelab-zt",
			"status": "OK",
			"assignedAddresses": ["fd00::1/64", "10.147.20.15/24"]
		},
		{
			"nwid": "abcdef0123456789",
			"name": "pending-net",
			"status": "ACCESS_DENIED",
			"assignedAddresses": []
		}
	]`
	got := parseZeroTierNetworks([]byte(raw))
	if len(got) != 2 {
		t.Fatalf("parseZeroTierNetworks len = %d, want 2", len(got))
	}
	if got[0].Provider != "zerotier" || !got[0].Connected || got[0].SelfIP != "10.147.20.15" ||
		got[0].SelfName != "homelab-zt" || got[0].NetworkID != "8056c2e21c000001" {
		t.Errorf("got[0] = %+v", got[0])
	}
	if got[1].Provider != "zerotier" || got[1].Connected || got[1].NetworkID != "abcdef0123456789" || got[1].SelfIP != "" {
		t.Errorf("got[1] = %+v", got[1])
	}

	if nets := parseZeroTierNetworks([]byte("null")); len(nets) != 0 {
		t.Errorf("expected empty for null, got %+v", nets)
	}
	if nets := parseZeroTierNetworks([]byte("not json")); len(nets) != 0 {
		t.Errorf("expected empty for invalid JSON, got %+v", nets)
	}
}
