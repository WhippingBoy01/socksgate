package resources

import (
	"runtime"
	"testing"
)

func TestParseCPUmax(t *testing.T) {
	tests := []struct {
		in   string
		want int
		ok   bool
	}{
		{"200000 100000", 2, true},
		{"150000 100000", 2, true}, // fractional CPUs round up
		{"100000 100000", 1, true},
		{"max 100000", 0, false},
		{"nonsense", 0, false},
		{"0 100000", 0, false},
	}
	for _, tt := range tests {
		got, ok := parseCPUmax(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseCPUmax(%q) = %d,%v want %d,%v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestParseMemoryMax(t *testing.T) {
	tests := []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"1073741824", 1 << 30, true},
		{"max", 0, false},
		{"9223372036854771712", 0, false}, // cgroup v1 unlimited
		{"", 0, false},
		{"nope", 0, false},
	}
	for _, tt := range tests {
		got, ok := parseMemoryMax(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("parseMemoryMax(%q) = %d,%v want %d,%v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestParseMeminfo(t *testing.T) {
	const data = "MemTotal:       14725016 kB\nMemFree: 123 kB\nMemAvailable:    3648820 kB\n"
	total, available := parseMeminfo(data)
	if total != 14725016*1024 {
		t.Errorf("total = %d", total)
	}
	if available != 3648820*1024 {
		t.Errorf("available = %d", available)
	}
}

func TestFlowEntriesScaling(t *testing.T) {
	tests := []struct {
		memory uint64
		want   uint32
	}{
		{0, 21845},         // floor: 4 MiB
		{128 << 20, 21845}, // 128 MiB -> 4 MiB budget floor
		{1 << 30, 87381},   // 1 GiB -> 16 MiB budget
		{16 << 30, 349525}, // 16 GiB -> capped at 64 MiB
		{1 << 40, 349525},  // huge -> cap
	}
	for _, tt := range tests {
		if got := (Info{MemoryBytes: tt.memory}).FlowEntries(); got != tt.want {
			t.Errorf("FlowEntries(%d) = %d, want %d", tt.memory, got, tt.want)
		}
	}
}

func TestApply(t *testing.T) {
	info := Apply()
	if info.GOMAXPROCS < 1 {
		t.Errorf("GOMAXPROCS = %d", info.GOMAXPROCS)
	}
	if info.MaxOpenFiles == 0 {
		t.Error("RLIMIT_NOFILE was not detected")
	}
	if info.MaxConnections < 512 {
		t.Errorf("MaxConnections = %d", info.MaxConnections)
	}
	t.Logf("applied: %+v", info)
}

func TestDetect(t *testing.T) {
	info := Detect()
	if info.CPUs < 1 || info.CPUs > runtime.NumCPU() {
		t.Errorf("CPUs = %d, host CPUs = %d", info.CPUs, info.HostCPUs)
	}
	if info.MemoryBytes == 0 {
		t.Error("memory was not detected")
	}
	if info.FlowEntries() == 0 {
		t.Error("flow entries = 0")
	}
	t.Logf("detected: %+v", info)
}
