package main

import "testing"

func TestUnitOf(t *testing.T) {
	cases := []struct {
		name, kind, service string
		ok                  bool
	}{
		{"ntfy.container", "container", "ntfy.service", true},
		{"immich.pod", "pod", "immich-pod.service", true},
		{"web.network", "network", "web-network.service", true},
		{"data.volume", "volume", "data-volume.service", true},
		{"app.image", "image", "app-image.service", true},
		{"stack.build", "build", "stack-build.service", true},
		{"job.kube", "kube", "job.service", true},
		{"notes.txt", "", "", false},
		{"README", "", "", false},
	}
	for _, c := range cases {
		kind, service, ok := unitOf(c.name)
		if ok != c.ok || kind != c.kind || service != c.service {
			t.Errorf("unitOf(%q) = (%q,%q,%v), want (%q,%q,%v)",
				c.name, kind, service, ok, c.kind, c.service, c.ok)
		}
	}
}

func TestParseShow(t *testing.T) {
	// Two units in one blob, blank-line separated, as `systemctl show` emits.
	out := "Id=ntfy.service\nLoadState=loaded\nActiveState=active\nSubState=running\n" +
		"UnitFileState=enabled\nResult=success\nExecMainStatus=0\nNRestarts=0\n\n" +
		"Id=kuma.service\nLoadState=loaded\nActiveState=failed\nSubState=failed\n" +
		"UnitFileState=generated\nResult=exit-code\nExecMainStatus=1\nNRestarts=7\n"

	got := parseShow(out)
	if len(got) != 2 {
		t.Fatalf("parseShow: got %d units, want 2", len(got))
	}
	if s := got["ntfy.service"]; s.Active != "active" || s.Sub != "running" || s.ExitCode != 0 {
		t.Errorf("ntfy status wrong: %+v", s)
	}
	kuma := got["kuma.service"]
	if kuma.Active != "failed" || kuma.ExitCode != 1 || kuma.Restarts != 7 {
		t.Errorf("kuma status wrong: %+v", kuma)
	}
	if kuma.UnitFile != "generated" {
		t.Errorf("kuma unitFile = %q, want generated", kuma.UnitFile)
	}
}
