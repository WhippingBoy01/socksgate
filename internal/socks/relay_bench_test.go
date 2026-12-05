package socks

import (
	"io"
	"net"
	"testing"
	"time"
)

// BenchmarkRelay measures one-way throughput through the relay (splice path,
// no idle timeout) into a discarding sink.
func BenchmarkRelay(b *testing.B) {
	sink, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer sink.Close()
	go func() {
		for {
			c, err := sink.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(io.Discard, c)
			}()
		}
	}()

	upstreamConn, err := net.Dial("tcp", sink.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer upstreamConn.Close()

	benchConn, relayConn := tcpPair(b)
	defer benchConn.Close()
	defer relayConn.Close()

	go relay(relayConn, upstreamConn, 0, NewMetrics())

	chunk := make([]byte, 256*1024)
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		if _, err := benchConn.Write(chunk); err != nil {
			b.Fatal(err)
		}
	}
	if err := benchConn.Close(); err != nil {
		b.Fatal(err)
	}
	// Give the relay a moment to flush before the connections are closed by
	// the deferred cleanup.
	relayConn.SetReadDeadline(time.Now().Add(time.Second))
}

func tcpPair(b *testing.B) (client, server net.Conn) {
	b.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	return client, <-accepted
}
