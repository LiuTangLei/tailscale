// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package quicip

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/LiuTangLei/wireguard-go/conn"
	"github.com/LiuTangLei/wireguard-go/tun"
	"github.com/LiuTangLei/wireguard-go/tun/tuntest"
	"tailscale.com/net/tstun"
	"tailscale.com/util/eventbus/eventbustest"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/filter"
)

// queueTestTUN gives each queue a separate input, so reading only the first
// queue cannot accidentally drain packets intended for another queue.
type queueTestTUN struct {
	tun.Device
	devices []tun.Device
}

func (t *queueTestTUN) Queues() []tun.Queue {
	qs := make([]tun.Queue, len(t.devices))
	for i, d := range t.devices {
		qs[i] = d
	}
	return qs
}

func (t *queueTestTUN) WriteTo(_ int, bufs [][]byte, offset int) (int, error) {
	return t.Device.Write(bufs, offset)
}

func (t *queueTestTUN) Close() error {
	for _, d := range t.devices {
		d.Close()
	}
	return nil
}

type queueTestBind struct {
	closed    chan struct{}
	closeOnce sync.Once
	sent      chan []byte
}

func (b *queueTestBind) Open(uint16) ([]conn.ReceiveFunc, uint16, error) {
	closed := make(chan struct{})
	b.closed = closed
	b.closeOnce = sync.Once{}
	return []conn.ReceiveFunc{func([]byte, []conn.ReceivedPacket) (int, error) {
		<-closed
		return 0, net.ErrClosed
	}}, 0, nil
}

func (b *queueTestBind) Close() error {
	if b.closed != nil {
		b.closeOnce.Do(func() { close(b.closed) })
	}
	return nil
}

func (*queueTestBind) SetMark(uint32) error { return nil }
func (*queueTestBind) BatchSize() int       { return 1 }

func (*queueTestBind) ParseEndpoint(string) (conn.Endpoint, error) {
	return conn.NewDefaultBind().ParseEndpoint("127.0.0.1:1")
}

func (b *queueTestBind) Send(bufs [][]byte, _ conn.Endpoint, offset int) error {
	for _, p := range bufs {
		select {
		case b.sent <- bytes.Clone(p[offset:]):
		case <-b.closed:
			return net.ErrClosed
		}
	}
	return nil
}

func TestDeviceDrainsTUNQueuesAndInjection(t *testing.T) {
	channels := []*tuntest.ChannelTUN{tuntest.NewChannelTUN(), tuntest.NewChannelTUN()}
	mq := &queueTestTUN{Device: channels[0].TUN()}
	for _, c := range channels {
		c.Outbound = make(chan []byte, 1)
		mq.devices = append(mq.devices, c.TUN())
	}
	w := tstun.Wrap(t.Logf, mq, new(usermetric.Registry), eventbustest.NewBus(t))
	w.SetFilter(filter.NewAllowAllForTest(t.Logf))
	w.Start()
	b := &queueTestBind{sent: make(chan []byte, 3)}
	d, err := New(w, b)
	if err != nil {
		w.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		go d.Close()
		select {
		case <-d.Done():
		case <-time.After(5 * time.Second):
			t.Error("Close did not stop all TUN, injection and carrier readers")
		}
	})
	peerKey := [32]byte{2}
	d.SetLocalIdentity([32]byte{1})
	d.SetPolicy(Policy{PeerAllowed: func(k [32]byte) bool { return k == peerKey }})
	d.SetRouteFunc(func(netip.Addr) ([32]byte, bool) { return peerKey, true })

	packets := make([][]byte, 3)
	want := make(map[string]bool)
	for i := range packets {
		packets[i] = tuntest.Ping(netip.AddrFrom4([4]byte{100, 64, 0, byte(i + 2)}), netip.MustParseAddr("100.64.0.1"))
		want[string(packets[i])] = true
	}
	for i, c := range channels {
		c.Outbound <- packets[i]
	}
	if err := w.InjectOutbound(packets[2]); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for range packets {
		select {
		case p := <-b.sent:
			if !want[string(p)] {
				t.Fatalf("unexpected or duplicate transmitted packet: %x", p)
			}
			delete(want, string(p))
		case <-deadline:
			t.Fatalf("did not transmit %d packets from TUN queues or InjectOutbound", len(want))
		}
	}
}
