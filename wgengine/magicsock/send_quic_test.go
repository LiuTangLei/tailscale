// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/LiuTangLei/wireguard-go/conn"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/nettype"
)

var _ interface {
	SendQUICBatch(context.Context, [][]byte, conn.Endpoint) error
} = (*connBind)(nil)

type quicBatchSocket struct {
	singletonTestConn
	write func([][]byte, netip.AddrPort, packet.GeneveHeader, int) error
}

func (s *quicBatchSocket) WriteBatchTo(b [][]byte, dst netip.AddrPort, gh packet.GeneveHeader, offset int) error {
	return s.write(b, dst, gh, offset)
}

func TestSendQUICBatchDirectAndPeerRelay(t *testing.T) {
	if !hasUDPTransport {
		t.Skip("requires UDP")
	}
	c := newConn(t.Logf)
	c.metrics = new(metrics)
	input := make([][]byte, 32)
	for i := range input {
		input[i] = bytes.Repeat([]byte{byte(0x40 + i)}, 2040-i)
	}
	original := slices.Clone(input)
	for _, ip := range []string{"192.0.2.1:12345", "[2001:db8::1]:12345"} {
		dst := epAddr{ap: netip.MustParseAddrPort(ip)}
		socket := new(quicBatchSocket)
		if dst.ap.Addr().Is4() {
			installSingletonTestConn(&c.pconn4, socket)
		} else {
			installSingletonTestConn(&c.pconn6, socket)
		}
		for _, relay := range []bool{false, true} {
			if relay {
				dst.vni.Set(7)
			}
			called := 0
			socket.write = func(b [][]byte, addr netip.AddrPort, gh packet.GeneveHeader, offset int) error {
				called++
				if addr != dst.ap || gh.VNI != dst.vni || len(b) != len(input) {
					t.Fatal("wrong destination, VNI or batch size")
				}
				for i, p := range b {
					if relay {
						if offset != 8 || gh.Encode(p) != nil || !bytes.Equal(p[8:], input[i]) {
							t.Fatal("missing private Geneve prefix")
						}
					} else if offset != 0 || &p[0] != &input[i][0] {
						t.Fatal("direct send copied payload or included headroom")
					}
				}
				return nil
			}
			ep := &endpoint{c: c, bestAddr: addrQuality{epAddr: dst}, trustBestAddrUntil: mono.Now().Add(time.Hour), heartbeatDisabled: true}
			if err := c.SendQUICBatch(t.Context(), input, ep); err != nil {
				t.Fatal(err)
			}
			if err := c.SendQUICBatch(nil, input, &lazyEndpoint{src: dst}); err != nil {
				t.Fatal(err)
			}
			if called != 2 {
				t.Fatalf("got %d batch writes, want 2", called)
			}
			for i, b := range input {
				if &b[0] != &original[i][0] || cap(b) != cap(original[i]) || !bytes.Equal(b, bytes.Repeat([]byte{byte(0x40 + i)}, 2040-i)) {
					t.Fatalf("caller buffer %d changed", i)
				}
			}
		}
	}
	if c.metrics.outboundPacketsIPv4Total.Value() != 32 || c.metrics.outboundPacketsPeerRelayIPv6Total.Value() != 32 {
		t.Fatal("wrong direct or relay packet count")
	}
}

func TestSendQUICBatchValidationAndRebind(t *testing.T) {
	if !hasUDPTransport {
		t.Skip("requires UDP")
	}
	c := newConn(t.Logf)
	c.metrics = new(metrics)
	c.checkNetworkUpDuringTests = true
	ep := &lazyEndpoint{src: epAddr{ap: netip.MustParseAddrPort("192.0.2.1:12345")}}
	ep.src.vni.Set(9)
	p := []byte{0x40, 1, 2}
	input := [][]byte{p}
	first, next := &singletonTestConn{err: net.ErrClosed}, new(singletonTestConn)
	installSingletonTestConn(&c.pconn4, first)
	first.beforeWrite = func() { installSingletonTestConn(&c.pconn4, next) }
	for _, invalid := range [][][]byte{make([][]byte, 33), {p, make([]byte, 2041)}} {
		if c.SendQUICBatch(nil, invalid, ep) == nil {
			t.Fatal("accepted invalid batch")
		}
	}
	c.networkUp.Store(false)
	if err := c.SendQUICBatch(nil, input, ep); !errors.Is(err, errNetworkDown) || c.metrics.outboundPacketsDroppedErrors.Value() != 1 {
		t.Fatalf("network down error = %v", err)
	}
	c.networkUp.Store(true)
	if first.singles+first.batches != 0 {
		t.Fatal("wrote before validation")
	}
	if err := c.SendQUICBatch(nil, input, ep); err != nil {
		t.Fatal(err)
	}
	var gh packet.GeneveHeader
	if first.singles != 1 || next.singles != 1 || gh.Decode(next.payload) != nil || gh.VNI.Get() != 9 || !bytes.Equal(next.payload[8:], p) {
		t.Fatal("singleton rebind lost Geneve encapsulation or payload")
	}
	if err := c.Send(input, ep, 0); err == nil {
		t.Fatal("ordinary WireGuard caller lost offset check")
	}
}

type quicSingleSocket struct {
	nettype.PacketConn
	cancel context.CancelFunc
	calls  int
}

func (s *quicSingleSocket) WriteToUDPAddrPort(p []byte, _ netip.AddrPort) (int, error) {
	s.calls++
	s.cancel()
	return len(p), nil
}

func TestSendQUICBatchCancellation(t *testing.T) {
	if !hasUDPTransport {
		t.Skip("requires UDP")
	}
	c := newConn(t.Logf)
	c.metrics = new(metrics)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := &quicSingleSocket{cancel: cancel}
	installSingletonTestConn(&c.pconn4, socket)
	ep := &lazyEndpoint{src: epAddr{ap: netip.MustParseAddrPort("192.0.2.1:12345")}}
	for range 2 {
		if err := c.SendQUICBatch(ctx, [][]byte{{0x41}, {0x42}}, ep); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want canceled", err)
		}
	}
	if socket.calls != 1 {
		t.Fatalf("got %d UDP writes, want 1", socket.calls)
	}
}

func TestSendQUICBatchDERP(t *testing.T) {
	c, ch, _ := relayQueueFixture(t)
	c.metrics = new(metrics)
	ep := &endpoint{c: c, derpAddr: netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1), heartbeatDisabled: true}
	input := [][]byte{{0x40, 1}, {0x40, 2}}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := c.SendQUICBatch(ctx, input, ep); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("full DERP queue error = %v", err)
	}
	if err := c.SendQUICBatch(nil, input, ep); err != nil {
		t.Fatal(err)
	}
	for range len(ch) {
		<-ch
	}
	if !hasUDPTransport {
		return
	}
	// Untrusted peer relay mirrors to DERP, which must retain its own raw
	// datagram, without the Geneve header or any caller-owned storage.
	ep.bestAddr.epAddr.ap = netip.MustParseAddrPort("192.0.2.1:12345")
	ep.bestAddr.epAddr.vni.Set(7)
	socket := new(singletonTestConn)
	installSingletonTestConn(&c.pconn4, socket)
	if err := c.SendQUICBatch(t.Context(), input[:1], ep); err != nil {
		t.Fatal(err)
	}
	clear(input[0])
	if socket.singles != 1 || len(ch) != 1 || !bytes.Equal((<-ch).b, []byte{0x40, 1}) {
		t.Fatal("DERP mirror did not retain its own unencapsulated payload")
	}
}

func TestSendQUICBatchCancelDuringWrite(t *testing.T) {
	if !hasUDPTransport {
		t.Skip("requires UDP")
	}
	for _, mode := range []string{"mirror-after-prefix", "mirror-after-success", "single-rebind", "batch-rebind"} {
		t.Run(mode, func(t *testing.T) {
			c, ch, _ := relayQueueFixture(t)
			c.metrics = new(metrics)
			for range len(ch) {
				<-ch
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			ep := &endpoint{c: c, heartbeatDisabled: true, derpAddr: netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1)}
			ep.bestAddr.ap = netip.MustParseAddrPort("192.0.2.1:12345")
			input := [][]byte{{0x40, 1}, {0x40, 2}}
			want := context.Canceled
			next := new(singletonTestConn)
			rebind := func() {
				cancel()
				installSingletonTestConn(&c.pconn4, next)
			}
			switch mode {
			case "mirror-after-prefix":
				// The first datagram succeeds, then cancellation interrupts
				// the rest of the batch on an untrusted (mirrored) path.
				installSingletonTestConn(&c.pconn4, &quicSingleSocket{cancel: cancel})
			case "mirror-after-success":
				input = input[:1]
				want = nil
				installSingletonTestConn(&c.pconn4, &singletonTestConn{beforeWrite: cancel})
			case "single-rebind":
				input = input[:1]
				installSingletonTestConn(&c.pconn4, &singletonTestConn{err: net.ErrClosed, beforeWrite: rebind})
			case "batch-rebind":
				installSingletonTestConn(&c.pconn4, &quicBatchSocket{write: func([][]byte, netip.AddrPort, packet.GeneveHeader, int) error {
					rebind()
					return net.ErrClosed
				}})
			}
			err := c.SendQUICBatch(ctx, input, ep)
			if !errors.Is(err, want) || len(ch) != 0 || next.singles+next.batches != 0 {
				t.Fatalf("err=%v DERP queued=%d UDP retries=%d", err, len(ch), next.singles+next.batches)
			}
		})
	}
}
