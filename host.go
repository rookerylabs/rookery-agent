// Host metrics + GPU inventory for the agent's own host. The control plane's
// hostinfo/gpu packages live in rookery's internal tree and can't be imported
// across module boundaries, so this is the agent-local reimplementation — same
// /proc reads and nvidia-smi/DRM probes, emitted as the api types the control
// plane decodes straight through.
package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	api "github.com/rookerylabs/rookery-agent-api"
)

// CPU utilization needs two /proc/stat samples; the agent is long-lived so it
// keeps the previous one between requests. First reading reports -1 (unknown);
// the control plane's next poll gets a real delta.
var (
	cpuMu     sync.Mutex
	prevIdle  uint64
	prevTotal uint64
)

func cpuPercent() int {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return -1
	}
	line, _, _ := strings.Cut(string(b), "\n")
	idle, total, ok := parseCPUStat(line)
	if !ok {
		return -1
	}
	cpuMu.Lock()
	defer cpuMu.Unlock()
	dIdle, dTotal := idle-prevIdle, total-prevTotal
	first := prevTotal == 0
	prevIdle, prevTotal = idle, total
	if first || dTotal == 0 || dIdle > dTotal {
		return -1
	}
	return int(100 * (dTotal - dIdle) / dTotal)
}

func parseCPUStat(line string) (idle, total uint64, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	for i, f := range fields[1:] {
		n, err := strconv.ParseUint(f, 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += n
		if i == 3 || i == 4 { // idle, iowait
			idle += n
		}
	}
	return idle, total, true
}

// hostMetrics reads the host-health snapshot from /proc; unreadable fields stay
// zero rather than failing the whole snapshot.
func hostMetrics() api.HostMetrics {
	var m api.HostMetrics
	m.Hostname, _ = os.Hostname()
	m.Cores = runtime.NumCPU()
	m.CPUPct = cpuPercent()
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		m.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) > 0 {
			m.Load1, _ = strconv.ParseFloat(fields[0], 64)
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) > 0 {
			f, _ := strconv.ParseFloat(fields[0], 64)
			m.UptimeSeconds = int64(f)
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields := strings.Fields(v)
			if len(fields) == 0 {
				continue
			}
			n, _ := strconv.ParseInt(fields[0], 10, 64)
			switch k {
			case "MemTotal":
				m.MemTotalKB = n
			case "MemAvailable":
				m.MemAvailKB = n
			}
		}
	}
	return m
}

// detectGPUs inventories the host's GPUs: NVIDIA via nvidia-smi (with metrics),
// AMD/Intel/bare-NVIDIA presence via the DRM sysfs tree. A broken nvidia-smi
// must not hide the AMD card next to it, so probe failures are swallowed.
func detectGPUs(ctx context.Context) []api.GPUDevice {
	devices := detectNvidia(ctx)
	haveSMI := len(devices) > 0
	for _, d := range detectDRM("/sys/class/drm") {
		if d.Vendor == "nvidia" && haveSMI {
			continue // nvidia-smi already reported it, with metrics
		}
		devices = append(devices, d)
	}
	if devices == nil {
		devices = []api.GPUDevice{}
	}
	return devices
}

func detectNvidia(ctx context.Context) []api.GPUDevice {
	smi, err := exec.LookPath("nvidia-smi")
	if err != nil {
		return nil
	}
	out, err := exec.CommandContext(ctx, smi,
		"--query-gpu=index,name,memory.total,memory.used,utilization.gpu",
		"--format=csv,noheader,nounits").Output()
	if err != nil {
		return nil
	}
	var devices []api.GPUDevice
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Split(line, ",")
		if len(fields) != 5 {
			continue
		}
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		idx, err := strconv.Atoi(fields[0])
		if err != nil {
			continue
		}
		devices = append(devices, api.GPUDevice{
			Index:          idx,
			Vendor:         "nvidia",
			Name:           fields[1],
			MemoryTotalMB:  atoiOr(fields[2], -1),
			MemoryUsedMB:   atoiOr(fields[3], -1),
			UtilizationPct: atoiOr(fields[4], -1),
		})
	}
	return devices
}

func detectDRM(root string) []api.GPUDevice {
	cards, _ := filepath.Glob(filepath.Join(root, "card[0-9]*"))
	var devices []api.GPUDevice
	for _, card := range cards {
		base := filepath.Base(card)
		if strings.Contains(base, "-") {
			continue // connector entries like card0-HDMI-A-1
		}
		dev := filepath.Join(card, "device")
		if d, ok := fromDRM(base,
			gpuReadFile(filepath.Join(dev, "vendor")),
			gpuReadFile(filepath.Join(dev, "mem_info_vram_total")),
			gpuReadFile(filepath.Join(dev, "mem_info_vram_used")),
			gpuReadFile(filepath.Join(dev, "gpu_busy_percent"))); ok {
			devices = append(devices, d)
		}
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Index < devices[j].Index })
	return devices
}

func fromDRM(base, vendorID, vramTotal, vramUsed, busy string) (api.GPUDevice, bool) {
	idx := atoiOr(strings.TrimPrefix(base, "card"), 0)
	switch strings.TrimSpace(vendorID) {
	case "0x1002": // AMD
		return api.GPUDevice{Index: idx, Vendor: "amd", Name: "AMD GPU (" + base + ")",
			MemoryTotalMB: bytesToMB(vramTotal), MemoryUsedMB: bytesToMB(vramUsed),
			UtilizationPct: atoiOr(strings.TrimSpace(busy), -1)}, true
	case "0x8086": // Intel
		return api.GPUDevice{Index: idx, Vendor: "intel", Name: "Intel GPU (" + base + ")",
			MemoryTotalMB: -1, MemoryUsedMB: -1, UtilizationPct: -1}, true
	case "0x10de": // NVIDIA — presence only, metrics need nvidia-smi
		return api.GPUDevice{Index: idx, Vendor: "nvidia", Name: "NVIDIA GPU (" + base + ")",
			MemoryTotalMB: -1, MemoryUsedMB: -1, UtilizationPct: -1}, true
	}
	return api.GPUDevice{}, false
}

func gpuReadFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(b)
}

func atoiOr(s string, fallback int) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return fallback
	}
	return n
}

func bytesToMB(s string) int {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return -1
	}
	return int(n / (1024 * 1024))
}
