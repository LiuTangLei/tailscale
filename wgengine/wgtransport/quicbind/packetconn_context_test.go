// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package quicbind

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/LiuTangLei/wireguard-go/conn"
	"tailscale.com/wgengine/wgtransport"
)

type contextHostBind struct {
	conn.Bind
	entered chan [][]byte
	release chan struct{}
}

func (*contextHostBind) BatchSize() int { return 1 }
func (*contextHostBind) Send([][]byte, conn.Endpoint, int) error {
	return errors.New("bypassed contextual host send")
}
func (h *contextHostBind) SendQUICBatch(ctx context.Context, p [][]byte, _ conn.Endpoint) error {
	h.entered <- p
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-h.release:
		return nil
	}
}
func TestPacketConnContextBatchOwnershipAndCancel(t *testing.T) {
	for _, count := range []int{1, 8} {
		t.Run(string(rune('0'+count)), func(t *testing.T) {
			h := &contextHostBind{entered: make(chan [][]byte, 1), release: make(chan struct{})}
			c := &contextBindPacketConn{newBindPacketConn(&generation{b: &Backend{host: wgtransport.Host{Bind: h}}})}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			packets := make([][]byte, count)
			for i := range packets {
				packets[i] = bytes.Repeat([]byte{byte(i + 1)}, 128)
			}
			done := make(chan error, 1)
			go func() { done <- c.WritePacketBatchContext(ctx, packets, &bindAddr{ep: &endpoint{}}) }()
			var held [][]byte
			select {
			case held = <-h.entered:
			case <-time.After(time.Second):
				t.Fatal("contextual writer not used")
			}
			if len(held) != count {
				t.Fatalf("ready batch split at host receive capacity: %d of %d", len(held), count)
			}
			for i, p := range held {
				if !bytes.Equal(p, packets[i]) || &p[0] != &packets[i][0] {
					t.Fatal("host did not borrow the original packet")
				}
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("cancel did not unblock adapter")
			}
		})
	}
}

func TestPacketConnContextHonorsWriteDeadline(t *testing.T) {
	h := &contextHostBind{entered: make(chan [][]byte, 1), release: make(chan struct{})}
	c := &contextBindPacketConn{newBindPacketConn(&generation{b: &Backend{host: wgtransport.Host{Bind: h}}})}
	c.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	done := make(chan error, 1)
	go func() { done <- c.WritePacketBatchContext(t.Context(), [][]byte{{1}}, &bindAddr{ep: &endpoint{}}) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked relay ignored write deadline")
	}
}

func TestPacketConnContextCapabilityMatchesHost(t *testing.T) {
	type contextWriter interface {
		WritePacketBatchContext(context.Context, [][]byte, net.Addr) error
	}
	plain := newBindPacketConn(&generation{b: &Backend{host: wgtransport.Host{Bind: &recordingBatchBind{batch: 8}}}})
	if _, ok := plain.packetConn().(contextWriter); ok {
		t.Fatal("uncancellable host advertised cancellable queue writes")
	}
	host := &contextHostBind{}
	cancellable := newBindPacketConn(&generation{b: &Backend{host: wgtransport.Host{Bind: host}}})
	if _, ok := cancellable.packetConn().(contextWriter); !ok {
		t.Fatal("cancellable host capability lost")
	}
}

type directHostBind struct {
	conn.Bind
	want  [][]byte
	ep    conn.Endpoint
	calls int
	fail  error
}

func (h *directHostBind) SendQUICBatch(ctx context.Context, p [][]byte, ep conn.Endpoint) error {
	h.calls++
	if ctx != nil || h.ep != ep || len(p) != len(h.want) {
		return errors.New("incorrect endpoint, context or batch size")
	}
	for i := range p {
		if len(p[i]) != len(h.want[i]) || &p[i][0] != &h.want[i][0] {
			return errors.New("unexpected payload copy or size")
		}
	}
	return h.fail
}

func TestPacketConnDirectHost(t *testing.T) {
	h := &directHostBind{ep: &endpoint{}}
	c := newBindPacketConn(&generation{b: &Backend{host: wgtransport.Host{Bind: h}}})
	defer c.Close()
	addr := &bindAddr{ep: h.ep}
	h.want = [][]byte{{1, 2, 3}}
	if n, err := c.WriteTo(h.want[0], addr); err != nil || n != 3 {
		t.Fatalf("WriteTo = %d, %v", n, err)
	}
	h.want = make([][]byte, maxOuterPacketBatch)
	for i := range h.want {
		h.want[i] = []byte{byte(i)}
	}
	if err := c.WritePacketBatch(h.want, addr); err != nil {
		t.Fatal(err)
	}
	if err := c.WritePacketBatch([][]byte{{1}, make([]byte, 2041)}, addr); err == nil || h.calls != 2 {
		t.Fatal("invalid group reached host")
	}
	h.fail = errors.New("partial write")
	if err := c.WritePacketBatch(h.want, addr); !errors.Is(err, h.fail) || h.calls != 3 {
		t.Fatal("failed write hidden or repeated")
	}
	stats := &c.g.b.counters
	if stats.RawBytesSent.Load() != 35 || stats.RawWriteBatches.Load() != 1 || stats.RawBatchPackets.Load() != 32 || stats.RawSingleWrites.Load() != 1 {
		t.Fatal("failed writes or split groups affected accounting")
	}
}
