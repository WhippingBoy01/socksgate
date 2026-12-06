package upstream

import "testing"

func TestSwitcher(t *testing.T) {
	a := NewPool(nil, Options{})
	b := NewPool(nil, Options{})
	s := NewSwitcher(a)
	if s.Pool() != a {
		t.Fatal("initial pool not returned")
	}
	s.Swap(b)
	if s.Pool() != b {
		t.Fatal("swapped pool not returned")
	}
	if _, _, err := s.DialContext(t.Context(), "127.0.0.1", 1, nil, nil, 0); err == nil {
		t.Fatal("expected dial to fail with an empty pool")
	}
}
