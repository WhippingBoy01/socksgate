// Package resources detects the CPU and memory available to the process and
// tunes the Go runtime accordingly.
//
// Detection is cgroup-aware (v1 and v2), so it also does the right thing
// inside containers, and falls back to /proc/meminfo and the CPU affinity
// mask on plain hosts.
package resources

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Info describes the resources detected at startup.
type Info struct {
	CPUs           int    // effective CPUs (affinity and cgroup quota)
	HostCPUs       int    // CPUs visible to the process before cgroup limits
	MemoryBytes    uint64 // effective memory limit (cgroup or host)
	HostMemory     uint64 // host/container-visible RAM
	MemAvailable   uint64 // MemAvailable, if known
	MemSource      string // "cgroup" or "host"
	Kernel         string // kernel release, e.g. 6.6.0-44-generic
	MaxOpenFiles   uint64 // soft RLIMIT_NOFILE after Apply
	MaxConnections int    // derived connection cap
	GOMAXPROCS     int    // value in effect after Apply
	GOMEMLIMIT     int64  // Go soft memory limit after Apply (-1 = unchanged)
}

// Apply detects resources and configures GOMAXPROCS and GOMEMLIMIT. Explicit
// GOMAXPROCS/GOMEMLIMIT environment variables are never overridden.
func Apply() Info {
	info := Detect()

	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(info.CPUs)
	}
	info.GOMAXPROCS = runtime.GOMAXPROCS(0)
	info.MaxOpenFiles = raiseOpenFiles()
	info.MaxConnections = info.maxConnections()

	if os.Getenv("GOMEMLIMIT") == "" && info.MemoryBytes > 0 {
		// Leave headroom for the kernel side (eBPF maps), the runtime and
		// other processes in the same cgroup.
		limit := info.MemoryBytes / 4 * 3
		if limit > math.MaxInt64 {
			limit = math.MaxInt64
		}
		debug.SetMemoryLimit(int64(limit))
	}
	info.GOMEMLIMIT = debug.SetMemoryLimit(-1)
	return info
}

// Detect reads CPU and memory limits without changing any runtime setting.
func Detect() Info {
	hostCPUs := runtime.NumCPU()
	cpus := hostCPUs
	if quota := cgroupCPUQuota(); quota > 0 && quota < cpus {
		cpus = quota
	}
	if cpus < 1 {
		cpus = 1
	}

	hostMem, available := hostMemory()
	mem, source := cgroupMemory()
	if mem == 0 || (hostMem > 0 && hostMem < mem) {
		mem = hostMem
		source = "host"
	}
	if source == "" {
		source = "host"
	}

	return Info{
		Kernel:       kernelRelease(),
		CPUs:         cpus,
		HostCPUs:     hostCPUs,
		MemoryBytes:  mem,
		HostMemory:   hostMem,
		MemAvailable: available,
		MemSource:    source,
	}
}

// raiseOpenFiles lifts the soft RLIMIT_NOFILE to the hard limit and returns
// the resulting soft limit.
func raiseOpenFiles() uint64 {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		return 0
	}
	if rl.Cur < rl.Max {
		rl.Cur = rl.Max
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &rl); err == nil {
			_ = unix.Getrlimit(unix.RLIMIT_NOFILE, &rl)
		}
	}
	return rl.Cur
}

// maxConnections derives a cap for concurrent proxied connections from the
// memory limit and the file descriptor limit (each connection uses two
// sockets). ~256 KiB per connection is a conservative estimate.
func (i Info) maxConnections() int {
	byMemory := int(i.MemoryBytes / (256 << 10))
	byFDs := 1024
	if i.MaxOpenFiles > 4096 {
		byFDs = int((i.MaxOpenFiles - 1024) / 4)
	}
	n := byMemory
	if byFDs < n {
		n = byFDs
	}
	if n < 512 {
		n = 512
	}
	if n > 131072 {
		n = 131072
	}
	return n
}

// FlowEntries sizes the eBPF flow table from available memory. Each LRU hash
// element costs roughly 224 bytes (flow key/value plus kernel bookkeeping);
// the table is capped at ~2% of RAM (4 MiB..64 MiB).
func (i Info) FlowEntries() uint32 {
	budget := i.MemoryBytes / 64
	if budget < 4<<20 {
		budget = 4 << 20
	}
	if budget > 64<<20 {
		budget = 64 << 20
	}
	entries := budget / 224
	if entries < 16384 {
		entries = 16384
	}
	if entries > 524288 {
		entries = 524288
	}
	return uint32(entries)
}

// MemLimitString formats the soft memory limit for logging.
func (i Info) MemLimitString() string {
	if i.GOMEMLIMIT <= 0 || i.GOMEMLIMIT == math.MaxInt64 {
		return "off"
	}
	return fmt.Sprintf("%dMiB", i.GOMEMLIMIT>>20)
}

// Attrs returns slog key/value pairs describing the detected resources.
func (i Info) Attrs() []any {
	return []any{
		"kernel", i.Kernel,
		"cpus", i.CPUs,
		"host_cpus", i.HostCPUs,
		"memory_mib", i.MemoryBytes >> 20,
		"memory_source", i.MemSource,
		"gomaxprocs", i.GOMAXPROCS,
		"gomemlimit", i.MemLimitString(),
		"max_open_files", i.MaxOpenFiles,
		"max_connections", i.MaxConnections,
	}
}

// ---- detection helpers ---------------------------------------------------

func kernelRelease() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return ""
	}
	return unix.ByteSliceToString(uts.Release[:])
}

func readFirst(paths ...string) (string, bool) {
	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil { // #nosec G304 -- fixed /proc and cgroup paths
			return strings.TrimSpace(string(data)), true
		}
	}
	return "", false
}

func cgroupV2Path(suffix string) string {
	if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) == 3 && parts[0] == "0" && parts[1] == "" {
				return filepath.Join("/sys/fs/cgroup", parts[2], suffix)
			}
		}
	}
	return filepath.Join("/sys/fs/cgroup", suffix)
}

func cgroupV1Path(controller, file string) string {
	if data, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.SplitN(line, ":", 3)
			if len(parts) != 3 {
				continue
			}
			for _, c := range strings.Split(parts[1], ",") {
				if c == controller {
					return filepath.Join("/sys/fs/cgroup", controller, parts[2], file)
				}
			}
		}
	}
	return filepath.Join("/sys/fs/cgroup", controller, file)
}

func cgroupCPUQuota() int {
	if s, ok := readFirst(cgroupV2Path("cpu.max"), "/sys/fs/cgroup/cpu.max"); ok {
		if n, ok := parseCPUmax(s); ok {
			return n
		}
	}

	quotaStr, ok := readFirst(
		cgroupV1Path("cpu", "cpu.cfs_quota_us"),
		"/sys/fs/cgroup/cpu/cpu.cfs_quota_us",
	)
	if !ok {
		return 0
	}
	quota, err := strconv.ParseInt(quotaStr, 10, 64)
	if err != nil || quota <= 0 {
		return 0
	}
	period := int64(100000)
	if s, ok := readFirst(
		cgroupV1Path("cpu", "cpu.cfs_period_us"),
		"/sys/fs/cgroup/cpu/cpu.cfs_period_us",
	); ok {
		if v, err := strconv.ParseInt(s, 10, 64); err == nil && v > 0 {
			period = v
		}
	}
	return int((quota + period - 1) / period)
}

// parseCPUmax parses a cgroup v2 "cpu.max" value ("$MAX $PERIOD" or
// "max $PERIOD"). It returns the rounded-up CPU count.
func parseCPUmax(s string) (int, bool) {
	fields := strings.Fields(s)
	if len(fields) != 2 || fields[0] == "max" {
		return 0, false
	}
	quota, err1 := strconv.ParseInt(fields[0], 10, 64)
	period, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil || quota <= 0 || period <= 0 {
		return 0, false
	}
	return int((quota + period - 1) / period), true
}

func hostMemory() (total, available uint64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	return parseMeminfo(string(data))
}

func parseMeminfo(s string) (total, available uint64) {
	for _, line := range strings.Split(s, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = v * 1024
		case "MemAvailable:":
			available = v * 1024
		}
	}
	return total, available
}

func cgroupMemory() (uint64, string) {
	if s, ok := readFirst(cgroupV2Path("memory.max"), "/sys/fs/cgroup/memory.max"); ok {
		if n, ok := parseMemoryMax(s); ok {
			return n, "cgroup"
		}
	}
	if s, ok := readFirst(
		cgroupV1Path("memory", "memory.limit_in_bytes"),
		"/sys/fs/cgroup/memory/memory.limit_in_bytes",
	); ok {
		if n, ok := parseMemoryMax(s); ok {
			return n, "cgroup"
		}
	}
	return 0, ""
}

// parseMemoryMax parses a cgroup memory limit. "max" and the huge v1
// "unlimited" sentinel are treated as no limit.
func parseMemoryMax(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "max" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v == 0 || v >= 1<<60 {
		return 0, false
	}
	return v, true
}
