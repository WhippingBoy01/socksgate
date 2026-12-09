package resources

import (
	"os"
	"runtime"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CoreUsage is the busy percentage of one CPU.
type CoreUsage struct {
	CPU     int     `json:"cpu"`
	Percent float64 `json:"percent"`
}

type coreTimes struct {
	total uint64
	idle  uint64
}

// Usage is a point-in-time view of the process's resource consumption.
type Usage struct {
	CPUs             int
	Cores            []CoreUsage
	CPUPercent       float64
	RSSBytes         uint64
	MemoryLimitBytes uint64
	GoHeapBytes      uint64
	Threads          int
	Goroutines       int
	Load1            float64
	Load5            float64
	Load15           float64
}

// Sampler computes CPU percentages from successive samples. It is safe for
// concurrent use and caches results for a short interval so that multiple
// callers (UI, metrics, status) do not produce noisy percentages.
type Sampler struct {
	mu        sync.Mutex
	cpus      int
	limit     uint64
	start     time.Time
	lastTime  time.Time
	lastCPU   float64
	last      Usage
	have      bool
	lastCores map[int]coreTimes
	allowed   map[int]bool
	samples   []metrics.Sample
}

// minSampleInterval is the shortest interval between computed CPU samples.
const minSampleInterval = time.Second

// NewSampler creates a sampler for the given detected resources.
func NewSampler(info Info) *Sampler {
	now := time.Now()
	return &Sampler{
		cpus:     info.CPUs,
		limit:    info.MemoryBytes,
		start:    now,
		lastTime: now,
		samples: []metrics.Sample{
			{Name: "/cpu/classes/total:cpu-seconds"},
			{Name: "/memory/classes/heap/objects:bytes"},
		},
	}
}

// Sample returns the current usage. CPU percent is relative to one core.
func (s *Sampler) Sample() Usage {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if s.have && now.Sub(s.lastTime) < minSampleInterval {
		return s.last
	}

	metrics.Read(s.samples)
	cpu := s.samples[0].Value.Float64()
	heap := s.samples[1].Value.Uint64()

	elapsed := now.Sub(s.lastTime).Seconds()
	pct := 0.0
	if elapsed > 0 {
		pct = (cpu - s.lastCPU) / elapsed * 100
	}
	if pct < 0 {
		pct = 0
	}
	s.lastCPU = cpu
	s.lastTime = now

	rss, threads := procStatus()
	load1, load5, load15 := loadAvg()

	s.last = Usage{
		CPUs:             s.cpus,
		Cores:            s.sampleCores(),
		CPUPercent:       pct,
		RSSBytes:         rss,
		MemoryLimitBytes: s.limit,
		GoHeapBytes:      heap,
		Threads:          threads,
		Goroutines:       runtime.NumGoroutine(),
		Load1:            load1,
		Load5:            load5,
		Load15:           load15,
	}
	s.have = true
	return s.last
}

// procStatus reads resident memory and the OS thread count.
func procStatus() (rss uint64, threads int) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "VmRSS:":
			if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				rss = kb * 1024
			}
		case "Threads:":
			threads, _ = strconv.Atoi(fields[1])
		}
	}
	return rss, threads
}

func loadAvg() (l1, l5, l15 float64) {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0
	}
	f := strings.Fields(string(data))
	if len(f) < 3 {
		return 0, 0, 0
	}
	l1, _ = strconv.ParseFloat(f[0], 64)
	l5, _ = strconv.ParseFloat(f[1], 64)
	l15, _ = strconv.ParseFloat(f[2], 64)
	return l1, l5, l15
}

// sampleCores computes per-core busy percentages from /proc/stat deltas.
func (s *Sampler) sampleCores() []CoreUsage {
	if s.allowed == nil {
		s.allowed = allowedCPUs()
	}
	now := readCoreTimes(s.allowed)
	if now == nil {
		return nil
	}

	out := make([]CoreUsage, 0, len(now))
	for cpu, t := range now {
		percent := 0.0
		if prev, ok := s.lastCores[cpu]; ok && t.total > prev.total {
			busy := (t.total - prev.total) - (t.idle - prev.idle)
			percent = float64(busy) / float64(t.total-prev.total) * 100
		}
		out = append(out, CoreUsage{CPU: cpu, Percent: percent})
	}
	s.lastCores = now
	slices.SortFunc(out, func(a, b CoreUsage) int { return a.CPU - b.CPU })
	return out
}

// allowedCPUs reads the CPU affinity mask so container views do not include
// unrelated host CPUs. Nil means "all CPUs".
func allowedCPUs() map[int]bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Cpus_allowed_list:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil
		}
		set := map[int]bool{}
		for _, part := range strings.Split(fields[1], ",") {
			if lo, hi, ok := strings.Cut(part, "-"); ok {
				a, err1 := strconv.Atoi(lo)
				b, err2 := strconv.Atoi(hi)
				if err1 != nil || err2 != nil {
					continue
				}
				for i := a; i <= b; i++ {
					set[i] = true
				}
			} else if n, err := strconv.Atoi(part); err == nil {
				set[n] = true
			}
		}
		if len(set) == 0 {
			return nil
		}
		return set
	}
	return nil
}

func readCoreTimes(allowed map[int]bool) map[int]coreTimes {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	out := map[int]coreTimes{}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "cpu") || strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		cpu, err := strconv.Atoi(strings.TrimPrefix(fields[0], "cpu"))
		if err != nil || (allowed != nil && !allowed[cpu]) {
			continue
		}
		var total, idle uint64
		for i, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				continue
			}
			total += v
			if i == 3 || i == 4 { // idle + iowait
				idle += v
			}
		}
		out[cpu] = coreTimes{total: total, idle: idle}
	}
	return out
}
