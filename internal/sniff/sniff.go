// Package sniff recovers the intended host name from the first bytes of a
// transparently intercepted TCP stream.
//
// A transparent proxy only sees the original destination IP address. Upstream
// SOCKS5 providers, however, often resolve the target themselves (and may use
// the host name for geo/targeting decisions). For TLS and HTTP we can recover
// the host name from the ClientHello SNI or the Host header without
// terminating TLS.
package sniff

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"time"
)

// Options controls how long and how much Read may consume.
type Options struct {
	Timeout  time.Duration
	MaxBytes int
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 100 * time.Millisecond
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 4096
	}
	return o
}

// Result is the outcome of sniffing a connection.
type Result struct {
	// Host is the recovered host name, or empty if none could be parsed.
	Host string
	// Buffered contains every byte read from the connection. It must be
	// forwarded to the upstream connection before relaying the rest.
	Buffered []byte
}

// Read inspects the beginning of conn. It never reads more than
// opts.MaxBytes and never blocks longer than opts.Timeout.
func Read(conn net.Conn, opts Options) Result {
	opts = opts.withDefaults()

	_ = conn.SetReadDeadline(time.Now().Add(opts.Timeout))
	defer conn.SetReadDeadline(time.Time{})

	buf := make([]byte, 0, min(opts.MaxBytes, 512))
	var tmp [1024]byte
	for len(buf) < opts.MaxBytes {
		want := min(len(tmp), opts.MaxBytes-len(buf))
		n, err := conn.Read(tmp[:want])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}

		host, needMore := parse(buf)
		if host != "" {
			return Result{Host: host, Buffered: buf}
		}
		if err != nil || !needMore {
			break
		}
	}

	host, _ := parse(buf)
	return Result{Host: host, Buffered: buf}
}

// parse inspects the accumulated prefix. needMore reports whether more bytes
// could still change the result.
func parse(buf []byte) (host string, needMore bool) {
	if len(buf) == 0 {
		return "", true
	}

	// TLS record (handshake, version 3.x).
	if buf[0] == 0x16 {
		if len(buf) < 5 {
			return "", true
		}
		if buf[1] != 0x03 {
			return "", false
		}
		recLen := int(binary.BigEndian.Uint16(buf[3:5]))
		if recLen <= 0 || recLen > 16384 {
			return "", false
		}
		if len(buf) < 5+recLen {
			return "", true
		}
		return parseClientHello(buf[5 : 5+recLen])
	}

	isHTTP, maybeHTTP := httpPrefix(buf)
	if isHTTP {
		if idx := bytes.Index(buf, []byte("\r\n\r\n")); idx >= 0 {
			return parseHTTPHost(buf[:idx]), false
		}
		return "", true
	}
	if maybeHTTP {
		return "", true
	}

	// Unknown protocol: stop waiting, keep the bytes for replay.
	return "", false
}

func be16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

// parseClientHello extracts the SNI extension from a TLS ClientHello.
func parseClientHello(b []byte) (string, bool) {
	if len(b) < 4 {
		return "", false
	}
	if b[0] != 0x01 { // ClientHello
		return "", false
	}
	hsLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if len(b) < 4+hsLen {
		return "", false
	}
	b = b[:4+hsLen]

	p := 4
	if len(b) < p+2+32 {
		return "", false
	}
	p += 2 + 32 // legacy version + random

	if len(b) < p+1 {
		return "", false
	}
	sidLen := int(b[p])
	p++
	if len(b) < p+sidLen {
		return "", false
	}
	p += sidLen

	if len(b) < p+2 {
		return "", false
	}
	csLen := be16(b[p:])
	p += 2
	if len(b) < p+csLen {
		return "", false
	}
	p += csLen

	if len(b) < p+1 {
		return "", false
	}
	compLen := int(b[p])
	p++
	if len(b) < p+compLen {
		return "", false
	}
	p += compLen

	if len(b) < p+2 {
		return "", false
	}
	extLen := be16(b[p:])
	p += 2
	if len(b) < p+extLen {
		return "", false
	}
	end := p + extLen

	for p+4 <= end {
		typ := be16(b[p:])
		l := be16(b[p+2:])
		p += 4
		if p+l > end {
			return "", false
		}
		if typ == 0x0000 { // server_name
			return parseSNI(b[p : p+l]), false
		}
		p += l
	}
	return "", false
}

func parseSNI(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	listLen := be16(data)
	if listLen > len(data)-2 {
		listLen = len(data) - 2
	}
	p := 2
	for p+3 <= 2+listLen {
		nameType := data[p]
		nameLen := be16(data[p+1:])
		p += 3
		if p+nameLen > len(data) {
			return ""
		}
		if nameType == 0 {
			return sanitizeHost(string(data[p : p+nameLen]))
		}
		p += nameLen
	}
	return ""
}

var (
	httpMethods = [][]byte{
		[]byte("GET "), []byte("POST "), []byte("PUT "), []byte("HEAD "),
		[]byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "),
		[]byte("CONNECT "), []byte("TRACE "),
	}
	hostHeader = []byte("host:")
	crlf       = []byte("\r\n")
)

func httpPrefix(buf []byte) (isHTTP, maybe bool) {
	for _, m := range httpMethods {
		if len(buf) >= len(m) {
			if bytes.HasPrefix(buf, m) {
				return true, true
			}
			continue
		}
		if bytes.HasPrefix(m, buf) {
			return false, true
		}
	}
	return false, false
}

func parseHTTPHost(head []byte) string {
	for len(head) > 0 {
		idx := bytes.Index(head, crlf)
		var line []byte
		if idx < 0 {
			line, head = head, nil
		} else {
			line, head = head[:idx], head[idx+len(crlf):]
		}
		if len(line) >= len(hostHeader) && bytes.EqualFold(line[:len(hostHeader)], hostHeader) {
			return sanitizeHost(string(bytes.TrimSpace(line[len(hostHeader):])))
		}
	}
	return ""
}

// sanitizeHost strips an optional port, brackets and control characters and
// rejects anything that does not look like a DNS name or IP literal.
func sanitizeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	// SplitHostPort allocates an error for the common "no port" case, so
	// only call it when a port separator is actually present.
	if strings.Contains(h, ":") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 255 {
		return ""
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return ""
	}
	// Only well-formed DNS names / IP literals. This keeps crafted SNI or
	// Host values from smuggling anything unexpected into the SOCKS5 request.
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-', r == '.', r == '_':
		default:
			return ""
		}
	}
	return h
}
