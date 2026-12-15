// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"net"
	"testing"
	"time"
)

func TestDERPCloseWithQueuedPacket(t *testing.T) {
	b := &connBind{Conn: &Conn{derpRecvCh: make(chan derpReadResult, 1)}}
	// A QUIC reader can exit on generation cancellation just before the
	// next packet arrives. Close must not depend on it reading again.
	copied := make(chan struct{})
	b.derpRecvCh <- derpReadResult{copyBuf: func([]byte) int { close(copied); return 0 }}
	done := make(chan error, 1)
	go func() { done <- b.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		<-b.derpRecvCh
		t.Fatal("Close blocked on a full DERP queue")
	}
	select {
	case <-copied:
	default:
		t.Fatal("DERP producer still waiting for packet release")
	}
	if _, err := b.receiveDERP(nil, nil); err != net.ErrClosed {
		t.Fatalf("receive after Close: %v", err)
	}
}

func TestDERPCloseWakesReceiver(t *testing.T) {
	b := &connBind{Conn: &Conn{derpRecvCh: make(chan derpReadResult, 1)}}
	done := make(chan error, 1)
	go func() { _, err := b.receiveDERP(nil, nil); done <- err }()
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != net.ErrClosed {
			t.Fatalf("receive after Close: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("receiver did not exit")
	}
}
