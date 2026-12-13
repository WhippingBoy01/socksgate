package resources

import (
	"reflect"
	"testing"
	"time"
)

func TestSampler(t *testing.T) {
	s := NewSampler(Detect())

	// Burn a little CPU so the first interval has something to report.
	deadline := time.Now().Add(20 * time.Millisecond)
	for time.Now().Before(deadline) {
	}

	first := s.Sample()
	if first.CPUs < 1 {
		t.Errorf("CPUs = %d, want >= 1", first.CPUs)
	}
	if first.Threads < 1 {
		t.Errorf("threads = %d, want >= 1", first.Threads)
	}
	if first.Goroutines < 1 {
		t.Errorf("goroutines = %d, want >= 1", first.Goroutines)
	}
	if first.RSSBytes == 0 {
		t.Error("RSS was not detected")
	}
	if first.CPUPercent < 0 {
		t.Errorf("CPU percent = %f", first.CPUPercent)
	}

	// Within the cache interval the same value is returned.
	if cached := s.Sample(); !reflect.DeepEqual(cached, first) {
		t.Errorf("sample within cache interval changed: %+v vs %+v", cached, first)
	}

	time.Sleep(1100 * time.Millisecond)
	second := s.Sample()
	if second.RSSBytes == 0 {
		t.Error("RSS disappeared")
	}
	t.Logf("first: %+v", first)
	t.Logf("second: %+v", second)
}
