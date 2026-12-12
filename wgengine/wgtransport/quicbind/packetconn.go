// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package quicbind

import (
	"net"
	"sync"
	"time"

	"github.com/LiuTangLei/wireguard-go/conn"
)

// bindAddr deliberately keeps the ORIGINAL host Endpoint. Converting its
// DstToString into an IP would break Tailscale's node-key addressing and DERP.
type bindAddr struct{ ep conn.Endpoint }

func (a *bindAddr) Network() string { return "magicsock" }
func (a *bindAddr) String() string  { return a.ep.DstToString() }

type localBindAddr struct{ port uint16 }

func (a localBindAddr) Network() string { return "magicsock" }
func (a localBindAddr) String() string  { return "magicsock" }

// One shared host slab may contain multiple packets and is immediately
// reused. Copy each encrypted datagram out of that slab once. The portable
// QUIC reader can then exchange its unused receive storage for these bytes.
const rawBufferSize = 1452 // quic-go protocol.MaxPacketBufferSize

type rawPacket struct {
	data []byte
	addr *bindAddr
}

var rawPackets = sync.Pool{New: func() any { return &rawPacket{data: make([]byte, rawBufferSize)} }}

func acquireRawPacket(data []byte, addr *bindAddr) *rawPacket {
	p := rawPackets.Get().(*rawPacket)
	p.data = append(p.data[:0], data...)
	p.addr = addr
	return p
}

func (p *rawPacket) release() {
	p.addr = nil
	if cap(p.data) == rawBufferSize {
		rawPackets.Put(p)
	}
}

type bindPacketConn struct {
	g                               *generation
	rx                              chan *rawPacket
	done                            chan struct{}
	once                            sync.Once
	deadlines                       sync.Mutex
	readDeadline, timeWriteDeadline time.Time
	changed                         chan struct{}
}

func newBindPacketConn(g *generation) *bindPacketConn {
	return &bindPacketConn{g: g, rx: make(chan *rawPacket, 2048), done: make(chan struct{}), changed: make(chan struct{})}
}
func (c *bindPacketConn) LocalAddr() net.Addr { return localBindAddr{c.g.port} }

// Socket buffers belong to magicsock (or to the externally supplied packet
// socket configured by Backend.Open), not to this logical peer PacketConn.
// A per-QUIC-connection request must not resize a shared socket or warn that
// this in-memory adapter is an unconfigured UDP socket.
func (c *bindPacketConn) SetReadBuffer(int) error  { return nil }
func (c *bindPacketConn) SetWriteBuffer(int) error { return nil }
func (c *bindPacketConn) Close() error             { c.once.Do(func() { close(c.done) }); return nil }
func (c *bindPacketConn) SetDeadline(t time.Time) error {
	c.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}
func (c *bindPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlines.Lock()
	c.readDeadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	c.deadlines.Unlock()
	return nil
}
func (c *bindPacketConn) SetWriteDeadline(t time.Time) error {
	c.deadlines.Lock()
	c.timeWriteDeadline = t
	c.deadlines.Unlock()
	return nil
}
func (c *bindPacketConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	data, addr, err := c.readPacket(buf, false)
	return len(data), addr, err
}

// ReadQUICPacket exchanges exclusive ownership on success only. ReadFrom
// never exchanges or retains caller storage, even for an exact size match.
func (c *bindPacketConn) ReadQUICPacket(buf []byte) ([]byte, net.Addr, error) {
	return c.readPacket(buf, true)
}

func (c *bindPacketConn) readPacket(buf []byte, exchange bool) ([]byte, net.Addr, error) {
	for {
		// A ready queue must not win the select after Close has returned.
		select {
		case <-c.done:
			return nil, nil, net.ErrClosed
		default:
		}
		c.deadlines.Lock()
		deadline := c.readDeadline
		changed := c.changed
		c.deadlines.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			if !time.Now().Before(deadline) {
				return nil, nil, &net.OpError{Op: "read", Net: "magicsock", Err: deadlineError{}}
			}
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		var r *rawPacket
		select {
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return nil, nil, net.ErrClosed
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timeout:
			return nil, nil, &net.OpError{Op: "read", Net: "magicsock", Err: deadlineError{}}
		case r = <-c.rx:
		}
		if timer != nil {
			timer.Stop()
		}
		select {
		case <-c.done:
			r.release()
			return nil, nil, net.ErrClosed
		default:
		}
		if len(r.data) > len(buf) {
			r.release()
			continue
		}
		addr := r.addr
		if exchange && cap(buf) == cap(r.data) {
			buf, r.data = r.data, buf
		} else {
			buf = buf[:copy(buf, r.data)]
		}
		r.release()
		return buf, addr, nil
	}
}
func (c *bindPacketConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	buffers := outerBatchBuffers.Get().(*[maxOuterPacketBatch][]byte)
	buffers[0] = buf
	err := c.WritePacketBatch(buffers[:1], addr)
	buffers[0] = nil
	outerBatchBuffers.Put(buffers)
	if err != nil {
		return 0, err
	}
	return len(buf), nil
}

type deadlineError struct{}

func (deadlineError) Error() string   { return "i/o timeout" }
func (deadlineError) Timeout() bool   { return true }
func (deadlineError) Temporary() bool { return true }

func (g *generation) readHost(fn conn.ReceiveFunc) {
	defer g.workers.Done()
	count := g.b.host.Bind.BatchSize()
	slab := make([]byte, 2*(1<<16-1))
	packets := make([]conn.ReceivedPacket, count)
	var addresses bindAddressCache
	for {
		n, err := fn(slab, packets)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			if packets[i].Size <= 0 || packets[i].Offset < 0 || packets[i].Offset+packets[i].Size > len(slab) || packets[i].Endpoint == nil {
				continue
			}
			data := packets[i].Bytes(slab)
			// Only QUIC uses this data plane. Existing discovery was consumed by the
			// host already. Never forward unknown or plain WG packets to WG in strict
			// mode, even if a stale/legacy peer sends them to the native socket.
			// Reject oversize packets before growing a pooled buffer or
			// occupying a queue slot the portable reader cannot use.
			if g.bridge == nil || len(data) < 21 || len(data) > rawBufferSize || data[0]&0x40 == 0 {
				g.b.counters.RawPacketsDropped.Add(1)
				continue
			}
			packet := acquireRawPacket(data, addresses.address(packets[i].Endpoint))
			select {
			case g.bridge.rx <- packet:
				g.b.counters.RawBytesReceived.Add(uint64(len(data)))
			case <-g.ctx.Done():
				packet.release()
				return
			default:
				packet.release()
				g.b.counters.ReceiveQueueDrops.Add(1)
			}
		}
		if g.ctx.Err() != nil {
			return
		}
	}
}

var _ net.PacketConn = (*bindPacketConn)(nil)
