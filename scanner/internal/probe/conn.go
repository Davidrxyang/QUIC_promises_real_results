package probe

import (
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"sync"
	"syscall"
	"time"
)

// countingConn wraps a connected UDP socket as a net.PacketConn for quic-go.
// A connected socket reports ICMP port unreachable as ECONNREFUSED, and the
// wrapper records how many packets came back and of which types, so a failed
// handshake can be split into "nothing came back" and "QUIC answered".
//
// It deliberately does not expose *net.UDPConn methods, so quic-go cannot
// bypass it with its optimized read path.
type countingConn struct {
	udp    *net.UDPConn
	remote net.Addr

	mu        sync.Mutex
	n         int
	sent      int
	types     []string
	icmp      bool
	firstSend time.Time // first datagram sent
	firstRecv time.Time // first datagram received
}

func newCountingConn(udp *net.UDPConn, remote net.Addr) *countingConn {
	return &countingConn{udp: udp, remote: remote}
}

func (c *countingConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := c.udp.Read(b)
	if err != nil {
		c.noteErr(err)
		return n, nil, err
	}
	c.mu.Lock()
	c.n++
	if c.n == 1 {
		c.firstRecv = time.Now()
	}
	if t := packetType(b[:n]); !slices.Contains(c.types, t) {
		c.types = append(c.types, t)
	}
	c.mu.Unlock()
	return n, c.remote, nil
}

func (c *countingConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	n, err := c.udp.Write(b)
	c.mu.Lock()
	first := c.sent == 0
	if err == nil {
		if c.sent == 0 {
			c.firstSend = time.Now()
		}
		c.sent++
	}
	c.mu.Unlock()
	if err != nil && !first {
		// After a datagram went out, an error on a later send is a queued
		// ICMP error from the path. On the very first send it is our own
		// routing (e.g. no IPv6 route) and stays a local error.
		c.noteErr(err)
	}
	return n, err
}

// noteErr records ICMP errors the kernel reports on the connected socket:
// port unreachable (ECONNREFUSED) and host or network unreachable.
func (c *countingConn) noteErr(err error) {
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) {
		c.mu.Lock()
		c.icmp = true
		c.mu.Unlock()
	}
}

func (c *countingConn) stats() (int, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n, slices.Clone(c.types)
}

// firstReply is the time from the first datagram sent to the first one
// received; zero if nothing came back.
func (c *countingConn) firstReply() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.firstRecv.IsZero() || c.firstSend.IsZero() {
		return 0
	}
	return c.firstRecv.Sub(c.firstSend)
}

func (c *countingConn) icmpSeen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.icmp
}

func (c *countingConn) Close() error                       { return c.udp.Close() }
func (c *countingConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *countingConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *countingConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *countingConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }

const (
	quicV1 = 0x00000001
	quicV2 = 0x6b3343cf
)

// packetType names a QUIC packet from its first bytes (RFC 9000 17, RFC 9369 3.2).
func packetType(b []byte) string {
	if len(b) == 0 {
		return "empty"
	}
	if b[0]&0x80 == 0 {
		return "short"
	}
	if len(b) < 5 {
		return "long_truncated"
	}
	bits := (b[0] >> 4) & 0x3
	switch binary.BigEndian.Uint32(b[1:5]) {
	case 0:
		return "version_negotiation"
	case quicV1:
		return [...]string{"initial", "0rtt", "handshake", "retry"}[bits]
	case quicV2:
		return [...]string{"retry", "initial", "0rtt", "handshake"}[bits]
	}
	return "long_other_version"
}

// quic-go tries to raise socket buffers through these.
func (c *countingConn) SetReadBuffer(n int) error  { return c.udp.SetReadBuffer(n) }
func (c *countingConn) SetWriteBuffer(n int) error { return c.udp.SetWriteBuffer(n) }
