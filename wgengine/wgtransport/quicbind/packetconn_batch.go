// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package quicbind

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/LiuTangLei/wireguard-go/conn"
)

const maxOuterPacketBatch = 32

// Reuse descriptors for WriteTo and hosts that require writable headroom.
// Neither may retain packet references after a send returns.
var outerBatchBuffers = sync.Pool{New: func() any { return new([maxOuterPacketBatch][]byte) }}

// MaxPacketBatchSize opts this bridge into larger already-paced ready batches.
// Older QUIC libraries continue sending their historical groups of at most 8.
func (*bindPacketConn) MaxPacketBatchSize() int { return maxOuterPacketBatch }

// A QUIC host borrows an already-paced vector of at most 32 encrypted
// datagrams, read-only until return. Its send capacity is independent of
// Bind.BatchSize (which also sizes receive slabs). A nil context requests
// normal non-blocking relay queueing as for Bind.Send.
type quicHostSender interface {
	SendQUICBatch(context.Context, [][]byte, conn.Endpoint) error
}

type contextBindPacketConn struct{ *bindPacketConn }

func (c *bindPacketConn) packetConn() net.PacketConn {
	if _, ok := c.g.b.host.Bind.(quicHostSender); ok {
		return &contextBindPacketConn{c}
	}
	return c
}

// WritePacketBatch implements quic-go's optional portable batch writer. Every
// input is already one encrypted QUIC UDP packet. No GSO/ECN/DF capability is
// advertised. Forwarding one same-endpoint batch lets magicsock use its own
// correct direct-UDP or relay implementation and retains relay headroom.
func (c *bindPacketConn) WritePacketBatch(input [][]byte, addr net.Addr) error {
	return c.writePacketBatch(nil, input, addr)
}

// WritePacketBatchContext backpressures relay sends without changing the
// existing 32-packet bound or descriptor ownership. Queue Close cancels ctx.
func (c *contextBindPacketConn) WritePacketBatchContext(ctx context.Context, input [][]byte, addr net.Addr) error {
	return c.writePacketBatch(ctx, input, addr)
}

func (c *bindPacketConn) writePacketBatch(ctx context.Context, input [][]byte, addr net.Addr) error {
	if len(input) == 0 {
		return nil
	}
	if len(input) > maxOuterPacketBatch {
		return errors.New("outer QUIC write batch exceeds bounded capacity")
	}
	select {
	case <-c.done:
		return net.ErrClosed
	default:
	}
	a, ok := addr.(*bindAddr)
	if !ok || a == nil || a.ep == nil {
		return conn.ErrWrongEndpointType
	}
	c.deadlines.Lock()
	deadline := c.timeWriteDeadline
	c.deadlines.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return deadlineError{}
	}
	// Validate the entire batch before any write, including for direct UDP.
	for _, p := range input {
		if len(p) > len(packetBuffer{}.small)-8 {
			return errors.New("oversized outer QUIC packet")
		}
	}
	if ctx != nil {
		if !deadline.IsZero() {
			var cancel context.CancelFunc
			ctx, cancel = context.WithDeadline(ctx, deadline)
			defer cancel()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	host := c.g.b.host.Bind
	if sender, ok := host.(quicHostSender); ok {
		if err := sender.SendQUICBatch(ctx, input, a.ep); err != nil {
			return err
		}
		c.recordWrite(input, len(input) == 1)
		return nil
	}

	// Other binds may prepend a relay header, so only pass writable copies.
	size := min(len(input), host.BatchSize())
	if size <= 0 {
		return errors.New("invalid host batch size")
	}
	buffers := outerBatchBuffers.Get().(*[maxOuterPacketBatch][]byte)
	var packets [maxOuterPacketBatch]*packetBuffer
	defer func() {
		clear(buffers[:size])
		outerBatchBuffers.Put(buffers)
		for _, packet := range packets[:size] {
			releasePacket(packet)
		}
	}()
	for i := range size {
		packets[i] = packetPool.Get().(*packetBuffer)
	}
	for start := 0; start < len(input); start += size {
		group := input[start:min(start+size, len(input))]
		for i, p := range group {
			buffers[i] = packets[i].small[:8+len(p)]
			copy(buffers[i][8:], p)
		}
		if err := host.Send(buffers[:len(group)], a.ep, 8); err != nil {
			return err
		}
		c.recordWrite(group, len(input) == 1)
	}
	return nil
}

func (c *bindPacketConn) recordWrite(packets [][]byte, single bool) {
	var bytes uint64
	for _, p := range packets {
		bytes += uint64(len(p))
	}
	counters := &c.g.b.counters
	counters.RawBytesSent.Add(bytes)
	if single {
		counters.RawSingleWrites.Add(1)
	} else {
		counters.RawWriteBatches.Add(1)
		counters.RawBatchPackets.Add(uint64(len(packets)))
	}
}
