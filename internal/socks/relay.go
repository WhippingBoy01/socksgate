package socks

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// relay copies data in both directions until both sides are done, propagating
// half-closes. It returns the number of bytes copied client->upstream and
// upstream->client. With idle > 0 the read deadlines are refreshed on every
// read.
func relay(client, upstream net.Conn, idle time.Duration, m *Metrics) (up, down int64) {
	var wg sync.WaitGroup
	wg.Add(2)
	go pipe(&wg, upstream, client, idle, &m.ClientToUpstreamByte, &up)
	go pipe(&wg, client, upstream, idle, &m.UpstreamToClientByte, &down)
	wg.Wait()
	return up, down
}

func pipe(wg *sync.WaitGroup, dst, src net.Conn, idle time.Duration, counter *atomic.Uint64, total *int64) {
	defer wg.Done()

	var r io.Reader = src
	if idle > 0 {
		r = &idleReader{conn: src, idle: idle}
	}

	n, err := io.Copy(dst, r)
	*total = n
	if n > 0 {
		counter.Add(uint64(n))
	}
	if err != nil {
		// Unblock the other direction; this also covers idle timeouts.
		src.Close()
		dst.Close()
		return
	}
	if cw, ok := dst.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	} else {
		dst.Close()
	}
}

type idleReader struct {
	conn net.Conn
	idle time.Duration
}

func (r *idleReader) Read(p []byte) (int, error) {
	if err := r.conn.SetReadDeadline(time.Now().Add(r.idle)); err != nil {
		return 0, err
	}
	return r.conn.Read(p)
}
