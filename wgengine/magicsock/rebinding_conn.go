// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"

	"tailscale.com/control/controlknobs"
	"tailscale.com/net/batching"
	"tailscale.com/net/netaddr"
	"tailscale.com/net/packet"
	"tailscale.com/syncs"
	"tailscale.com/types/nettype"
)

// RebindingUDPConn is a UDP socket that can be re-bound.
// Unix has no notion of re-binding a socket, so we swap it out for a new one.
type RebindingUDPConn struct {
	// pconnAtomic is a pointer to the value stored in pconn, but doesn't
	// require acquiring mu. It's used for reads/writes and only upon failure
	// do the reads/writes then check pconn (after acquiring mu) to see if
	// there's been a rebind meanwhile.
	// pconn isn't really needed, but makes some of the code simpler
	// to keep it distinct.
	// Neither is expected to be nil, sockets are bound on creation.
	pconnAtomic atomic.Pointer[nettype.PacketConn]

	mu    syncs.Mutex // held while changing pconn (and pconnAtomic)
	pconn nettype.PacketConn
	port  uint16
}

// setConnLocked sets the provided nettype.PacketConn. It should be called only
// after acquiring RebindingUDPConn.mu. It upgrades the provided
// nettype.PacketConn to a batchingConn when appropriate. This upgrade is
// intentionally pushed closest to where read/write ops occur in order to avoid
// disrupting surrounding code that assumes nettype.PacketConn is a
// *net.UDPConn. knobs may be nil.
func (c *RebindingUDPConn) setConnLocked(p nettype.PacketConn, network string, knobs *controlknobs.Knobs) {
	if hasUDPTransport {
		p = batching.TryUpgradeToConn(p, network, "magicsock_udp_rxq_overflows", knobs)
	}
	c.pconn = p
	c.pconnAtomic.Store(&p)
	c.port = uint16(c.localAddrLocked().Port)
}

// currentConn returns c's current pconn, acquiring c.mu in the process.
func (c *RebindingUDPConn) currentConn() nettype.PacketConn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pconn
}

func (c *RebindingUDPConn) readFromWithInitPconn(pconn nettype.PacketConn, b []byte) (int, netip.AddrPort, error) {
	for {
		n, addr, err := pconn.ReadFromUDPAddrPort(b)
		if err != nil && pconn != c.currentConn() {
			pconn = *c.pconnAtomic.Load()
			continue
		}
		return n, addr, err
	}
}

// ReadFromUDPAddrPort reads a packet from c into b.
// It returns the number of bytes copied and the source address.
func (c *RebindingUDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	return c.readFromWithInitPconn(*c.pconnAtomic.Load(), b)
}

// WriteWireGuardBatchTo writes buffs to addr. It serves primarily as an alias
// for [batching.Conn.WriteBatchTo], with fallback to single packet operations
// if c.pconn is not a [batching.Conn].
//
// WriteWireGuardBatchTo assumes buffs are WireGuard packets, which is notable
// for Geneve encapsulation: Geneve protocol is set to [packet.GeneveProtocolWireGuard],
// and the control bit is left unset.
func (c *RebindingUDPConn) WriteWireGuardBatchTo(buffs [][]byte, addr epAddr, offset int) error {
	return c.writeBatchTo(sendBatch{buffs: buffs, offset: offset}, addr)
}

// Each slot owns its storage and grows only when first used by a peer relay.
var quicRelayBuffers = sync.Pool{New: func() any { return new([maxQUICBatchSize][]byte) }}

func (c *RebindingUDPConn) writeBatchTo(batch sendBatch, addr epAddr) error {
	buffs, offset := batch.buffs, batch.offset
	if batch.quic && addr.vni.IsSet() {
		// Geneve encoding writes into the prefix. Give it private headroom
		// without changing the original QUIC buffers used by a DERP mirror.
		relay := quicRelayBuffers.Get().(*[maxQUICBatchSize][]byte)
		defer quicRelayBuffers.Put(relay)
		offset = packet.GeneveFixedHeaderLength
		for i, p := range buffs {
			if relay[i] == nil {
				relay[i] = make([]byte, offset+maxQUICPayload)
			}
			relay[i] = relay[i][:offset+len(p)]
			copy(relay[i][offset:], p)
		}
		buffs = relay[:len(buffs)]
	} else if !batch.quic && offset != packet.GeneveFixedHeaderLength {
		return fmt.Errorf("RebindingUDPConn.WriteWireGuardBatchTo: [unexpected] offset (%d) != Geneve header length (%d)", offset, packet.GeneveFixedHeaderLength)
	}
	gh := packet.GeneveHeader{
		Protocol: packet.GeneveProtocolWireGuard,
		VNI:      addr.vni,
	}
	for {
		pconn := *c.pconnAtomic.Load()
		if batch.quic && !gh.VNI.IsSet() && len(buffs) > 1 {
			n, err := writeDirectQUIC(batch.ctx, pconn, addr.ap, buffs)
			buffs = buffs[n:]
			if err != nil {
				if pconn != c.currentConn() && len(buffs) > 0 {
					// A partial vector write can leave just one datagram,
					// which would otherwise bypass the vector's ctx check.
					if batch.ctx != nil && batch.ctx.Err() != nil {
						return batch.ctx.Err()
					}
					continue
				}
				return err
			}
			if len(buffs) == 0 {
				return nil
			}
		}
		b, ok := pconn.(batching.Conn)
		if !ok || len(buffs) == 1 {
			// A singleton has nothing to coalesce. Avoid setting up/resetting a
			// full sendmmsg/GSO vector (128 slots on Linux) for one datagram.
			// Use the same connection and rebind retry path; Geneve headroom,
			// deadlines and packet boundaries remain identical.
			for j, buf := range buffs {
				// Without kernel batching each datagram is a separate write.
				if batch.ctx != nil && (j > 0 || len(buffs) != len(batch.buffs)) {
					if err := batch.ctx.Err(); err != nil {
						return err
					}
				}
				if gh.VNI.IsSet() {
					gh.Encode(buf)
				} else {
					buf = buf[offset:]
				}
				_, err := c.writeToUDPAddrPortWithInitPconn(batch.ctx, pconn, buf, addr.ap)
				if err != nil {
					return err
				}
			}
			return nil
		}
		err := b.WriteBatchTo(buffs, addr.ap, gh, offset)
		if err != nil {
			if pconn != c.currentConn() {
				if batch.ctx != nil && batch.ctx.Err() != nil {
					return batch.ctx.Err()
				}
				continue
			}
			return err
		}
		return err
	}
}

// ReadBatch is an alias for [batching.Conn.ReadBatch] with fallback to single
// packet operations if c.pconn is not a [batching.Conn].
func (c *RebindingUDPConn) ReadBatch(slab []byte, batchingPackets []batching.ReceivedPacket) (int, error) {
	for {
		pconn := *c.pconnAtomic.Load()
		b, ok := pconn.(batching.Conn)
		if !ok {
			n, ap, err := c.readFromWithInitPconn(pconn, slab)
			if err == nil {
				batchingPackets[0].Offset = 0
				batchingPackets[0].Size = n
				batchingPackets[0].Source = netaddr.Unmap(ap)
				return 1, nil
			}
			return 0, err
		}
		n, err := b.ReadBatch(slab, batchingPackets)
		if err != nil && pconn != c.currentConn() {
			continue
		}
		return n, err
	}
}

func (c *RebindingUDPConn) Port() uint16 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.port
}

func (c *RebindingUDPConn) LocalAddr() *net.UDPAddr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.localAddrLocked()
}

func (c *RebindingUDPConn) localAddrLocked() *net.UDPAddr {
	return c.pconn.LocalAddr().(*net.UDPAddr)
}

// errNilPConn is returned by RebindingUDPConn.Close when there is no current pconn.
// It is for internal use only and should not be returned to users.
var errNilPConn = errors.New("nil pconn")

func (c *RebindingUDPConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeLocked()
}

func (c *RebindingUDPConn) closeLocked() error {
	if c.pconn == nil {
		return errNilPConn
	}
	c.port = 0
	return c.pconn.Close()
}

func (c *RebindingUDPConn) writeToUDPAddrPortWithInitPconn(ctx context.Context, pconn nettype.PacketConn, b []byte, addr netip.AddrPort) (int, error) {
	for {
		n, err := pconn.WriteToUDPAddrPort(b, addr)
		if err != nil && pconn != c.currentConn() {
			if ctx != nil && ctx.Err() != nil {
				return n, ctx.Err()
			}
			pconn = *c.pconnAtomic.Load()
			continue
		}
		return n, err
	}
}

func (c *RebindingUDPConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	return c.writeToUDPAddrPortWithInitPconn(nil, *c.pconnAtomic.Load(), b, addr)
}

func (c *RebindingUDPConn) SyscallConn() (syscall.RawConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sc, ok := c.pconn.(syscall.Conn)
	if !ok {
		return nil, errUnsupportedConnType
	}
	return sc.SyscallConn()
}
