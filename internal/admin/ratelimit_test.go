package admin

import (
	"net/http"
	"testing"
	"time"
)

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter(10, 3)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if ok, _ := l.allow("a"); !ok {
			t.Fatalf("request %d was limited too early", i)
		}
	}
	ok, wait := l.allow("a")
	if ok || wait <= 0 {
		t.Fatalf("4th request: ok=%v wait=%v", ok, wait)
	}
	if ok, _ := l.allow("b"); !ok {
		t.Fatal("a different client was limited")
	}

	now = now.Add(200 * time.Millisecond)
	if ok, _ := l.allow("a"); !ok {
		t.Fatal("tokens were not refilled")
	}
}

func TestRateLimitMiddleware(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	limited := false
	for i := 0; i < 150; i++ {
		if w := do(t, h, "GET", "/api/v1/status", "", ""); w.Code == http.StatusTooManyRequests {
			limited = true
			if w.Header().Get("Retry-After") == "" {
				t.Error("missing Retry-After")
			}
			break
		}
	}
	if !limited {
		t.Fatal("no request was rate limited within the burst")
	}
	if w := do(t, h, "GET", "/healthz", "", ""); w.Code != http.StatusOK {
		t.Fatalf("health endpoint was limited: %d", w.Code)
	}
}
