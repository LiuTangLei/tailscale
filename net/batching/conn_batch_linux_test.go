// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package batching

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
	"tailscale.com/control/controlknobs"
	"tailscale.com/net/packet"
)

func newLoopbackBatchConn(t testing.TB, disable bool) *linuxBatchingConn {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	var knobs controlknobs.Knobs
	knobs.DisableUDPGSO.Store(disable)
	knobs.DisableUDPGRO.Store(disable)
	c, ok := TryUpgradeToConn(pc, "udp4", "", &knobs).(*linuxBatchingConn)
	if !ok {
		t.Skip("UDP batching unavailable")
	}
	return c
}

func TestBatchLoopbackIntegrity(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		c := newLoopbackBatchConn(t, disabled)
		if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		addr := c.pc.LocalAddr().(*net.UDPAddr).AddrPort()
		buffs := make([][]byte, 32)
		for i := range buffs {
			buffs[i] = bytes.Repeat([]byte{byte(i)}, 1100)
		}
		if err := c.WriteBatchTo(buffs, addr, packet.GeneveHeader{}, 0); err != nil {
			t.Fatal(err)
		}
		slab := make([]byte, 2*ReadSlabMultiple)
		packets := make([]ReceivedPacket, 2*MinimumReadBatchSize)
		reads := 0
		for next := 0; next < len(buffs); {
			n, err := c.ReadBatch(slab, packets)
			if err != nil || n <= 0 || next+n > len(buffs) {
				t.Fatalf("read n=%d after %d: %v", n, next, err)
			}
			reads++
			for _, p := range packets[:n] {
				if p.Source != addr || !bytes.Equal(slab[p.Offset:p.Offset+p.Size], buffs[next]) {
					t.Fatalf("incorrect packet %d", next)
				}
				next++
			}
		}
		t.Logf("GSO=%t GRO=%t 32 packets, %d reads", c.txOffload.Load(), c.rxOffload, reads)
	}
}

type countBatchWriter struct{ last int }

func (*countBatchWriter) ReadBatch([]ipv6.Message, int) (int, error) { panic("unexpected read") }
func (w *countBatchWriter) WriteBatch(msgs []ipv6.Message, _ int) (int, error) {
	w.last = len(msgs)
	return len(msgs), nil
}

func BenchmarkBatchWriterStorage(b *testing.B) {
	c := newLoopbackBatchConn(b, false)
	b.ReportAllocs()
	for b.Loop() {
		_ = c.msgsPool.New()
	}
}
func BenchmarkBatchGSO32(b *testing.B) {
	c := newLoopbackBatchConn(b, false)
	w := new(countBatchWriter)
	c.xpc = w
	c.txOffload.Store(true)
	addr := netip.MustParseAddrPort("127.0.0.1:42")
	buffs := make([][]byte, 32)
	for i := range buffs {
		buffs[i] = make([]byte, 1100)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := c.WriteBatchTo(buffs, addr, packet.GeneveHeader{}, 0); err != nil {
			b.Fatal(err)
		}
	}
	if w.last != 1 {
		b.Fatalf("got %d messages, want 1", w.last)
	}
}
