package resources

import (
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Usage is a point-in-time view of the process's resource consumption.
type Usage struct {
	CPUs             int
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
	mu       sync.Mutex
	cpus     int
	limit    uint64
	start    time.Time
	lastTime time.Time
	lastCPU  float64
	last     Usage
	have     bool
	samples  []metrics.Sample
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
