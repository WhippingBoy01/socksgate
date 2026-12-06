package sniff

import (
	"net"
	"testing"
	"time"
)

func readFromPipe(t *testing.T, payload []byte) Result {
	t.Helper()
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		server.Write(payload)
		server.Close()
	}()
	return Read(client, Options{Timeout: time.Second, MaxBytes: 4096})
}

func TestHTTPHost(t *testing.T) {
	req := []byte("GET /index.html HTTP/1.1\r\nUser-Agent: test\r\nHost: example.com:8080\r\n\r\n")
	res := readFromPipe(t, req)
	if res.Host != "example.com" {
		t.Fatalf("host = %q, want example.com", res.Host)
	}
	if string(res.Buffered) != string(req) {
		t.Fatalf("buffered bytes were not preserved")
	}
}

func TestTLSSNI(t *testing.T) {
	hello := buildClientHello("www.example.com")
	res := readFromPipe(t, hello)
	if res.Host != "www.example.com" {
		t.Fatalf("host = %q, want www.example.com", res.Host)
	}
	if len(res.Buffered) != len(hello) {
		t.Fatalf("buffered %d bytes, want %d", len(res.Buffered), len(hello))
	}
}

func TestTLSFragmented(t *testing.T) {
	hello := buildClientHello("fragmented.example")
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	go func() {
		server.Write(hello[:8])
		time.Sleep(20 * time.Millisecond)
		server.Write(hello[8:])
		server.Close()
	}()
	res := Read(client, Options{Timeout: time.Second, MaxBytes: 4096})
	if res.Host != "fragmented.example" {
		t.Fatalf("host = %q, want fragmented.example", res.Host)
	}
}

func TestUnknownProtocol(t *testing.T) {
	payload := []byte("SSH-2.0-OpenSSH_9.6\r\n")
	start := time.Now()
	res := readFromPipe(t, payload)
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("unknown protocol was not rejected quickly")
	}
	if res.Host != "" {
		t.Fatalf("host = %q, want empty", res.Host)
	}
	if string(res.Buffered) != string(payload) {
		t.Fatal("buffered bytes were not preserved")
	}
}

func TestSanitizeHost(t *testing.T) {
	valid := map[string]string{
		"example.com":          "example.com",
		"Example.COM.":         "Example.COM",
		"sub-domain.example":   "sub-domain.example",
		"93.184.216.34":        "93.184.216.34",
		"example.com:8443":     "example.com",
		"host_with_underscore": "host_with_underscore",
	}
	for in, want := range valid {
		if got := sanitizeHost(in); got != want {
			t.Errorf("sanitizeHost(%q) = %q, want %q", in, got, want)
		}
	}
	invalid := []string{
		"", "   ", "evil host", "evil\x00host", "a/b", "a@b", "..", "[2001:db8::1]:443",
	}
	for _, in := range invalid {
		if got := sanitizeHost(in); got != "" {
			t.Errorf("sanitizeHost(%q) = %q, want empty", in, got)
		}
	}
}

func TestNoDataTimeout(t *testing.T) {
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	start := time.Now()
	res := Read(client, Options{Timeout: 50 * time.Millisecond, MaxBytes: 128})
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Read blocked for %s", elapsed)
	}
	if len(res.Buffered) != 0 || res.Host != "" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

// buildClientHello builds a minimal TLS 1.2 ClientHello with an SNI extension.
func buildClientHello(sni string) []byte {
	name := []byte(sni)

	entry := []byte{0x00, byte(len(name) >> 8), byte(len(name))}
	entry = append(entry, name...)
	list := []byte{byte(len(entry) >> 8), byte(len(entry))}
	list = append(list, entry...)
	ext := []byte{0x00, 0x00, byte(len(list) >> 8), byte(len(list))}
	ext = append(ext, list...)

	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session id length
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00) // compression methods
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)

	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

func BenchmarkParseTLSClientHello(b *testing.B) {
	hello := buildClientHello("www.example.com")
	b.SetBytes(int64(len(hello)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if host, _ := parse(hello); host != "www.example.com" {
			b.Fatalf("host = %q", host)
		}
	}
}

func BenchmarkParseHTTPHost(b *testing.B) {
	req := []byte("GET /index.html HTTP/1.1\r\nUser-Agent: bench\r\nHost: example.com\r\nAccept: */*\r\n\r\n")
	b.SetBytes(int64(len(req)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if host, _ := parse(req); host != "example.com" {
			b.Fatalf("host = %q", host)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
	f.Add([]byte{0x16, 0x03, 0x01, 0x00})
	f.Add(buildClientHello("example.com"))
	f.Fuzz(func(t *testing.T, data []byte) {
		host, _ := parse(data)
		if len(host) > 255 {
			t.Fatalf("host longer than 255 bytes: %d", len(host))
		}
	})
}
