// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package quicbind

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"tailscale.com/wgengine/wgtransport"
	"tailscale.com/wgengine/wgtransport/nodeauth"
)

func stalledHTTP3Peer(t *testing.T, maxStreams int64, handler http.Handler) (*peer, <-chan error) {
	t.Helper()
	pair := newTestPair(t, "http3-magicsock", func(c *Config) { c.AutoTrust = true; c.Peers = nil })
	client, server := pair.backends[0], pair.backends[1]
	config := server.quicConfig()
	config.MaxIncomingStreams = maxStreams
	listener, err := quic.ListenAddr("127.0.0.1:0", server.tlsConfig(nil), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	h3 := &http3.Server{EnableDatagrams: true, Handler: handler}
	t.Cleanup(func() { _ = h3.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	serverDone := make(chan error, 1)
	go func() {
		q, err := listener.Accept(ctx)
		if err == nil {
			err = h3.ServeQUICConn(q)
		}
		serverDone <- err
	}()
	if _, _, err := client.Bind().Open(0); err != nil {
		t.Fatal(err)
	}
	pair.bases[0].setRemote(listener.Addr().String())
	p, err := client.active.Load().peer(pair.keys[1].Public().Raw32(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return p, serverDone
}

func TestHTTP3StreamCreditWaitHasHandshakeDeadline(t *testing.T) {
	// Complete provisional TLS and send valid HTTP/3 SETTINGS, but never grant
	// stream credit. A stalled peer must not pin the sender actor indefinitely.
	p, serverDone := stalledHTTP3Peer(t, -1, nil)
	result := make(chan error, 1)
	go func() {
		_, err := p.getSession()
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stream-credit wait: %v; want handshake deadline", err)
		}
	case <-time.After(13 * time.Second):
		t.Fatal("stream-credit wait escaped the HTTP/3 handshake deadline")
	}
	p.mu.Lock()
	stuck := p.session != nil || p.dialing != nil
	p.mu.Unlock()
	if stuck || p.g.b.counters.Connections.Load() != 0 {
		t.Fatal("stalled provisional connection retained an actor or installed a session")
	}
	select {
	case <-serverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed-out provisional QUIC connection was not closed")
	}
}

func TestHTTP3RetirementCancelsProvisionalCONNECT(t *testing.T) {
	entered := make(chan struct{})
	p, serverDone := stalledHTTP3Peer(t, 1, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-r.Context().Done()
	}))
	result := make(chan error, 1)
	go func() {
		_, err := p.getSession()
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("provisional CONNECT did not reach response-header wait")
	}
	// This is the cancellation performed when a revoked actor is reclaimed.
	// No installed session exists yet for closeSession to interrupt.
	p.retired.Store(true)
	p.cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("retired provisional connection installed a session")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("retirement left CONNECT blocked until its header deadline")
	}
	select {
	case <-serverDone:
	case <-time.After(3 * time.Second):
		t.Fatal("retirement retained the provisional QUIC connection")
	}
}

func TestHTTP3FailureEndsHandshake(t *testing.T) {
	p, _ := stalledHTTP3Peer(t, 1, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	var states []wgtransport.SessionState
	p.g.b.host.SessionChanged = func(_ [32]byte, state wgtransport.SessionState) {
		states = append(states, state)
	}
	if _, err := p.getSession(); err == nil {
		t.Fatal("503 accepted")
	}
	if !slices.Equal(states, []wgtransport.SessionState{wgtransport.SessionHandshake, wgtransport.SessionExpired}) {
		t.Fatalf("state transitions after 503 = %v", states)
	}
}

func TestHTTP3ProvisionalDialHandoff(t *testing.T) {
	for _, scenario := range []string{"cancel", "rebind", "incoming", "refresh"} {
		t.Run(scenario, func(t *testing.T) {
			pair := newTestPair(t, "http3-magicsock", func(c *Config) { c.AutoTrust, c.Peers = true, nil })
			client, server := pair.backends[0], pair.backends[1]
			entered, release := make(chan struct{}), make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			// Hold exactly one CONNECT response. Other connections, including
			// a simultaneous inbound session, can still complete.
			var stall atomic.Bool
			original := server.host.NodeHandshake
			server.host.NodeHandshake = func(l, r [32]byte, initiator bool, binding []byte) (nodeauth.Handshake, error) {
				if !initiator && stall.CompareAndSwap(true, false) {
					close(entered)
					<-release
					return nil, errNodeProof
				}
				return original(l, r, initiator, binding)
			}
			var states []wgtransport.SessionState
			client.host.SessionChanged = func(_ [32]byte, state wgtransport.SessionState) {
				states = append(states, state)
			}
			pair.open(t)
			key := pair.keys[1].Public().Raw32()
			p, err := client.active.Load().peer(key, nil)
			if err != nil {
				t.Fatal(err)
			}
			var old *session
			if scenario == "refresh" {
				old, err = p.getSession()
				if err != nil {
					t.Fatal(err)
				}
				waitTicket(t, client.clientSessionCache(key))
				client.forgetResumption(key)
			}
			stall.Store(true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 1)
			go func() { _, err := p.getSessionContext(ctx, old); result <- err }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("CONNECT did not reach the responder")
			}
			switch scenario {
			case "cancel":
				cancel()
			case "rebind":
				client.NetworkChanged(true, true)
			case "incoming":
				remote, err := server.active.Load().peer(pair.keys[0].Public().Raw32(), nil)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := remote.getSession(); err != nil {
					t.Fatal(err)
				}
				waitFor(t, "inbound session did not take over", p.hasLiveSession)
				resume()
			case "refresh":
				resume()
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("stalled or refused dial succeeded")
				}
				if (scenario == "cancel" || scenario == "rebind") && !errors.Is(err, context.Canceled) {
					t.Fatalf("dial: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("failed to release provisional dial")
			}
			client.eventMu.Lock()
			got := slices.Clone(states)
			client.eventMu.Unlock()
			want := []wgtransport.SessionState{wgtransport.SessionHandshake, wgtransport.SessionEstablished}
			if scenario == "cancel" || scenario == "rebind" {
				want[1] = wgtransport.SessionExpired
				next, stop := context.WithTimeout(t.Context(), 2*time.Second)
				s, err := p.getSessionContext(next, nil)
				stop()
				if err != nil {
					t.Fatalf("redial: %v", err)
				}
				waitTicket(t, client.clientSessionCache(key))
				if s.q.Context().Err() != nil {
					t.Fatal("caller cancellation closed installed session")
				}
			} else if !p.hasLiveSession() || old != nil && old.q.Context().Err() != nil {
				t.Fatal("failed dial closed the working session")
			}
			if !slices.Equal(got, want) {
				t.Fatalf("state transitions = %v, want %v", got, want)
			}
		})
	}
}

func TestHTTP3CancellationDuringResumedRefresh(t *testing.T) {
	pair := newTestPair(t, "http3-magicsock")
	client, server := pair.backends[0], pair.backends[1]
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	var stall atomic.Bool
	server.host.PeerAllowed = func([32]byte) bool {
		if stall.CompareAndSwap(true, false) {
			close(entered)
			<-release
		}
		return true
	}
	pair.open(t)
	key := pair.keys[1].Public().Raw32()
	p, err := client.active.Load().peer(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	old, err := p.getSession()
	if err != nil {
		t.Fatal(err)
	}
	waitTicket(t, client.clientSessionCache(key))
	stall.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := p.getSessionContext(ctx, old); result <- err }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("resumption did not reach responder")
	}
	waitFor(t, "refresh did not use early CONNECT", func() bool { return client.counters.ZeroRTTAttempts.Load() == 1 })
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("refresh: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("resumed CONNECT did not cancel")
	}
	if old.q.Context().Err() != nil || !p.hasLiveSession() {
		t.Fatal("canceled refresh interrupted active traffic")
	}
}
