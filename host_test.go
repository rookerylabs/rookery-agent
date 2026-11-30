package main

import (
	"os"
	"sync"
	"testing"
	"time"
)

func TestParseNetDev(t *testing.T) {
	sample := "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n      lo: 9999 0 0 0 0 0 0 0 8888 0 0 0 0 0 0 0\n    wlan0: 3000 0 0 0 0 0 0 0 4000 0 0 0 0 0 0 0\n"
	rx, tx, ok := parseNetDev(sample)
	if !ok || rx != 4000 || tx != 6000 {
		t.Fatalf("parseNetDev = %d, %d, %v; want 4000, 6000, true", rx, tx, ok)
	}
	// Header only / no interface content → ok=false
	headerOnly := "Inter-|   Receive |  Transmit\n face |bytes |bytes\n"
	if _, _, ok := parseNetDev(headerOnly); ok {
		t.Errorf("parseNetDev header-only: want !ok")
	}
	// Loopback only → !ok
	loOnly := "Inter-|   Receive |  Transmit\n face |bytes |bytes\n      lo: 100 0 0 0 0 0 0 0 200 0 0 0 0 0 0 0\n"
	if _, _, ok := parseNetDev(loOnly); ok {
		t.Errorf("parseNetDev lo-only: want !ok")
	}
	// Malformed non-numeric line → ok=false
	bad := "Inter-|   Receive |  Transmit\n face |bytes |bytes\n    eth0: abc 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n"
	if _, _, ok := parseNetDev(bad); ok {
		t.Errorf("parseNetDev malformed: want !ok")
	}
	// Non-numeric in later field
	bad2 := "Inter-|   Receive |  Transmit\n face |bytes |bytes\n    eth0: 1000 0 0 0 0 0 0 0 2000 0 0 0 0 x 0 0\n"
	if _, _, ok := parseNetDev(bad2); ok {
		t.Errorf("parseNetDev malformed later field: want !ok")
	}
	// Short <16-field line → !ok
	short := "Inter-|   Receive |  Transmit\n face |bytes |bytes\n    eth0: 1000 0 0\n"
	if _, _, ok := parseNetDev(short); ok {
		t.Errorf("parseNetDev short line: want !ok")
	}
	// Missing colon
	bad3 := "Inter-|   Receive |  Transmit\n face |bytes |bytes\n    eth0 1000 0 0 0 0 0 0 0 2000 0 0 0 0 0 0 0\n"
	if _, _, ok := parseNetDev(bad3); ok {
		t.Errorf("parseNetDev missing colon: want !ok")
	}
}

func TestFsBytes(t *testing.T) {
	total, avail := fsBytes(1000, 400, 4096)
	if total != 4096000 || avail != 1638400 {
		t.Fatalf("fsBytes = %d, %d; want 4096000, 1638400", total, avail)
	}
	total, avail = fsBytes(0, 0, 4096)
	if total != 0 || avail != 0 {
		t.Fatalf("fsBytes zero = %d, %d; want 0, 0", total, avail)
	}
}

func TestDiskBytesSmoke(t *testing.T) {
	total, avail := diskBytes()
	if total <= 0 {
		t.Fatalf("diskBytes total = %d, want > 0", total)
	}
	if avail < 0 {
		t.Fatalf("diskBytes avail = %d, want >= 0", avail)
	}
	if total < avail {
		t.Fatalf("diskBytes total %d < avail %d", total, avail)
	}
}

func TestNetRatesTwoSample(t *testing.T) {
	// Skip if live /proc/net/dev has no non-loopback interface.
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		t.Skipf("cannot read /proc/net/dev: %v", err)
	}
	if _, _, ok := parseNetDev(string(b)); !ok {
		t.Skip("no non-loopback interface in /proc/net/dev, skipping net rate test")
	}
	// Reset net sampler state.
	netMu.Lock()
	prevNetRx = 0
	prevNetTx = 0
	prevNetAt = time.Time{}
	netMu.Unlock()

	rx1, tx1 := netRates()
	if rx1 != -1 || tx1 != -1 {
		t.Fatalf("first netRates = %v, %v; want -1, -1", rx1, tx1)
	}
	time.Sleep(20 * time.Millisecond)
	rx2, tx2 := netRates()
	if rx2 < 0 || tx2 < 0 {
		t.Fatalf("second netRates = %v, %v; want both >= 0", rx2, tx2)
	}
}

func TestHostMetricsWiresDiskNet(t *testing.T) {
	// Reset net state so hostMetrics doesn't leak previous test timing.
	netMu.Lock()
	prevNetRx = 0
	prevNetTx = 0
	prevNetAt = time.Time{}
	netMu.Unlock()
	m := hostMetrics()
	if m.Hostname == "" {
		t.Errorf("hostMetrics hostname empty")
	}
	if m.Cores <= 0 {
		t.Errorf("hostMetrics cores = %d, want > 0", m.Cores)
	}
	if m.DiskTotalBytes <= 0 {
		t.Errorf("hostMetrics DiskTotalBytes = %d, want > 0", m.DiskTotalBytes)
	}
	if m.DiskAvailBytes < 0 {
		t.Errorf("hostMetrics DiskAvailBytes = %d, want >= 0", m.DiskAvailBytes)
	}
	if m.DiskTotalBytes < m.DiskAvailBytes {
		t.Errorf("hostMetrics total %d < avail %d", m.DiskTotalBytes, m.DiskAvailBytes)
	}
	// Net rates are -1 on first sample after reset; ensure they are either -1 or >=0.
	if m.NetRxBytesSec != -1 && m.NetRxBytesSec < 0 {
		t.Errorf("NetRxBytesSec = %v, want -1 or >= 0", m.NetRxBytesSec)
	}
	if m.NetTxBytesSec != -1 && m.NetTxBytesSec < 0 {
		t.Errorf("NetTxBytesSec = %v, want -1 or >= 0", m.NetTxBytesSec)
	}
}

func TestNetRatesConcurrency(t *testing.T) {
	netMu.Lock()
	prevNetRx = 0
	prevNetTx = 0
	prevNetAt = time.Time{}
	netMu.Unlock()

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				rx, tx := netRates()
				if rx != -1 && rx < 0 {
					t.Errorf("unexpected negative rx rate: %v", rx)
				}
				if tx != -1 && tx < 0 {
					t.Errorf("unexpected negative tx rate: %v", tx)
				}
			}
		}()
	}
	wg.Wait()
}
