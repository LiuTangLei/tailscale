// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js && !wasm && !plan9

package magicsock

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

func failoverFixture(t *testing.T, err error) (*endpoint, *singletonTestConn, chan derpWriteRequest) {
	t.Helper()
	if !hasUDPTransport {
		t.Skip("requires UDP")
	}
	c, ch, _ := relayQueueFixture(t)
	c.metrics = new(metrics)
	for range len(ch) {
		<-ch
	}
	dst := netip.MustParseAddrPort("192.0.2.1:12345")
	ep := &endpoint{
		c:                  c,
		publicKey:          key.NewNode().Public(),
		heartbeatDisabled:  true,
		bestAddr:           addrQuality{epAddr: epAddr{ap: dst}},
		trustBestAddrUntil: mono.Now().Add(trustUDPAddrDuration),
		derpAddr:           netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, 1),
	}
	socket := &singletonTestConn{err: &net.OpError{Op: "write", Net: "udp", Err: err}}
	installSingletonTestConn(&c.pconn4, socket)
	return ep, socket, ch
}

func TestUnreachableUDPUsesDERPImmediately(t *testing.T) {
	for _, mode := range []string{"direct", "peer-relay", "wireguard", "already-mirrored"} {
		t.Run(mode, func(t *testing.T) {
			ep, socket, ch := failoverFixture(t, syscall.EHOSTUNREACH)
			switch mode {
			case "peer-relay":
				ep.bestAddr.vni.Set(7)
				socket.err = &net.OpError{Op: "write", Net: "udp", Err: syscall.ENETUNREACH}
			case "already-mirrored":
				ep.trustBestAddrUntil = 0
			}
			packets := [][]byte{{0x40, 1}, {0x40, 2}}
			var err error
			if mode == "wireguard" {
				for i, b := range packets {
					packets[i] = append(make([]byte, 8), b...)
				}
				err = ep.c.Send(packets, ep, 8)
			} else {
				err = ep.c.SendQUICBatch(t.Context(), packets, ep)
			}
			if err != nil || socket.batches != 1 || len(ch) != len(packets) {
				t.Fatalf("first send: err=%v UDP attempts=%d DERP queued=%d", err, socket.batches, len(ch))
			}
			for i, b := range packets {
				clear(b)
				got := <-ch
				if got.pubKey != ep.publicKey || !bytes.Equal(got.b, []byte{0x40, byte(i + 1)}) {
					t.Fatalf("packet %d: wrong DERP peer or payload", i)
				}
			}
			if ep.bestAddr.ap.IsValid() || ep.heartBeatTimer != nil || len(ep.sentPing) != 0 {
				t.Fatal("retained failed path or started background probing")
			}
		})
	}
}

func TestUnreachableUDPRespectsRouteAndCancellation(t *testing.T) {
	for _, mode := range []string{"no-derp", "wg-only", "expired", "cancel", "other-error"} {
		t.Run(mode, func(t *testing.T) {
			ep, socket, ch := failoverFixture(t, syscall.EHOSTUNREACH)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var want error = syscall.EHOSTUNREACH
			switch mode {
			case "no-derp":
				ep.derpAddr = netip.AddrPort{}
			case "wg-only":
				ep.isWireguardOnly = true
			case "expired":
				socket.beforeWrite = func() { ep.expired = true }
			case "cancel":
				socket.beforeWrite = cancel
				want = context.Canceled
			case "other-error":
				socket.err = syscall.EMSGSIZE
				want = socket.err
			}
			err := ep.c.SendQUICBatch(ctx, [][]byte{{0x40}}, ep)
			if !errors.Is(err, want) || len(ch) != 0 {
				t.Fatalf("err=%v, want %v, DERP queued=%d", err, want, len(ch))
			}
			if mode == "other-error" && !ep.bestAddr.ap.IsValid() {
				t.Fatal("unrelated error cleared a trusted path")
			}
		})
	}
}

func TestUnreachableUDPWaitsForDERPQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ep, _, ch := failoverFixture(t, syscall.ENETUNREACH)
		for range cap(ch) {
			ch <- derpWriteRequest{}
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		err := ep.c.SendQUICBatch(ctx, [][]byte{{0x40}}, ep)
		if !errors.Is(err, context.DeadlineExceeded) || len(ch) != cap(ch) {
			t.Fatalf("err=%v, DERP queue length=%d", err, len(ch))
		}
	})
}

func TestLateUDPFailureKeepsNewPath(t *testing.T) {
	for _, mode := range []string{"new-path", "same-path-refreshed"} {
		t.Run(mode, func(t *testing.T) {
			ep, socket, ch := failoverFixture(t, syscall.EHOSTUNREACH)
			next := ep.bestAddr
			if mode == "new-path" {
				next.ap = netip.MustParseAddrPort("192.0.2.2:5678")
			}
			until := ep.trustBestAddrUntil.Add(time.Second)
			writing, refreshed := make(chan struct{}), make(chan struct{})
			go func() {
				<-writing
				ep.mu.Lock()
				ep.setBestAddrLocked(next)
				ep.trustBestAddrUntil = until
				ep.mu.Unlock()
				close(refreshed)
			}()
			socket.beforeWrite = func() {
				close(writing)
				<-refreshed
			}
			err := ep.c.SendQUICBatch(nil, [][]byte{{0x40}}, ep)
			if err != nil || len(ch) != 1 || ep.bestAddr != next || ep.trustBestAddrUntil != until {
				t.Fatalf("err=%v DERP queued=%d best=%v", err, len(ch), ep.bestAddr)
			}
		})
	}
}
