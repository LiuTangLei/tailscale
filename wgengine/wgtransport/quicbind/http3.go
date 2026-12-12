// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package quicbind

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	quic "github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"tailscale.com/util/httpm"
)

// Normal HTTP datagrams use CONNECT-IP context 0 (RFC 9484). Context 2 is
// allocated by the CONNECT client for our explicitly negotiated, bounded
// fragmentation extension. Never send the private fragment format to a peer
// that did not echo the extension. QUIC and HTTP/3 wire formats remain standard.
const fragmentHeaderName = "Connect-IP-Fragmentation"
const fragmentHeaderValue = "v1; context=2"
const publicPage = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Welcome</title></head><body><main><h1>Welcome</h1><p>This service is online.</p></main></body></html>\n"

type h3ConnKey struct{}
type http3State struct {
	server   *http3.Server
	tcp      *http.Server
	listener net.Listener
	mu       sync.Mutex
	tunnels  map[*quic.Conn]chan struct{} // closed after session installation or admission failure
}

func parseHTTP3URL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u == nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Path == "" || !strings.HasPrefix(u.Path, "/") {
		return nil, errors.New("http3_url must be an absolute https URL with a path and no credentials or fragment")
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return nil, errors.New("http3_url must use ASCII URI encoding")
		}
	}
	if strings.ContainsAny(s, "{}") {
		return nil, errors.New("http3_url must be expanded, not a URI template")
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid HTTP/3 origin port")
		}
	}
	return u, nil
}

func (g *generation) initHTTP3() error {
	h := &http3State{tunnels: make(map[*quic.Conn]chan struct{})}
	h.server = &http3.Server{
		EnableDatagrams: true, MaxHeaderBytes: 16 << 10, IdleTimeout: 2 * time.Minute,
		Handler:     http.HandlerFunc(g.handleHTTP3),
		ConnContext: func(ctx context.Context, q *quic.Conn) context.Context { return context.WithValue(ctx, h3ConnKey{}, q) },
	}
	g.h3 = h
	if addr := g.b.factory.cfg.HTTP3TCPListen; addr != "" {
		if g.b.host.ListenTCP == nil {
			return errors.New("HTTP/3 public HTTPS listener requires host-protected ListenTCP")
		}
		ln, err := g.b.host.ListenTCP(g.ctx, "tcp", addr)
		if err != nil {
			return err
		}
		h.listener = ln
		h.tcp = &http.Server{Handler: http.HandlerFunc(g.servePublic), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{g.b.factory.cert}},
		}
		g.workers.Add(1)
		go func() {
			defer g.workers.Done()
			if err := h.tcp.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				g.b.host.Logf("http3-ip: public HTTPS listener stopped: %v", err)
			}
		}()
	}
	return nil
}
func (g *generation) closeHTTP3() {
	if g.h3 == nil {
		return
	}
	_ = g.h3.server.Close()
	if g.h3.tcp != nil {
		_ = g.h3.tcp.Close()
	}
	if g.h3.listener != nil {
		_ = g.h3.listener.Close()
	}
}

// Public GET/HEAD requests need no client certificate and can be viewed by a
// normal browser. There is no forwarding, redirect-to-target or open proxy.
func (g *generation) servePublic(w http.ResponseWriter, r *http.Request) {
	origin := g.b.factory.http3URL
	if origin == nil || r.Host != origin.Host || (r.Method != "GET" && r.Method != "HEAD") || r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.ProtoMajor == 3 {
		g.b.counters.HTTP3PublicPages.Add(1)
	}
	if r.ProtoMajor == 3 {
		g.b.counters.HTTP3PublicRequests.Add(1)
	}
	port := origin.Port()
	if port == "" {
		port = "443"
	}
	w.Header().Set("Alt-Svc", `h3=":`+port+`"; ma=86400`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(publicPage)))
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == "GET" {
		_, _ = io.WriteString(w, publicPage)
	}
}

func sameHTTP3Target(r *http.Request, u *url.URL) bool {
	return r.URL != nil && u != nil && r.Host == u.Host && r.URL.EscapedPath() == u.EscapedPath() && r.URL.RawQuery == u.RawQuery
}

func (g *generation) handleHTTP3(w http.ResponseWriter, r *http.Request) {
	g.b.counters.HTTP3Requests.Add(1)
	if r.Method != httpm.CONNECT {
		g.servePublic(w, r)
		return
	}
	if r.Proto == "HTTP/3.0" && r.ProtoMajor == 3 && g.b.factory.cfg.TCPStreams {
		g.handleTCPStream(w, r)
		return
	}
	deny := func(code int) { g.b.counters.HTTP3Rejected.Add(1); http.Error(w, http.StatusText(code), code) }
	u := g.b.factory.http3URL
	matches := sameHTTP3Target(r, u)
	if g.b.factory.cfg.AutoTrust {
		matches = matches || sameHTTP3Target(r, automaticPeerURL(g.b.localNodeKey()))
	}
	if r.Proto != "connect-ip" || !matches {
		deny(http.StatusNotFound)
		return
	}
	q, ok := r.Context().Value(h3ConnKey{}).(*quic.Conn)
	if !ok || r.TLS == nil || !g.b.identityOK.Load() {
		deny(http.StatusNotFound)
		return
	}
	resumeRequest := r.Header.Get("Authorization") == resumeAuthorization
	// Ordinary authentication uses the completed TLS exporter. A resumed
	// request is authenticated by a single-use PSK issued after node proof.
	if !resumeRequest {
		if err := awaitTLS(r.Context(), q); err != nil {
			return
		}
	}
	epoch, identityEpoch := g.b.authEpoch.Load(), g.b.identityEpoch.Load()
	var resume resumeIdentity
	var k [32]byte
	var requestProof nodeProof
	var authenticatedPeer *peer
	var attempt *lifecycleStamp
	var err error
	if resumeRequest {
		resume, err = g.b.resumedIdentity(q, r)
		if err != nil {
			g.b.counters.ResumeAuthRejected.Add(1)
			deny(http.StatusTooEarly)
			return
		}
		k = resume.Peer
	} else if g.b.factory.cfg.AutoTrust {
		// The initiator identity is encrypted in IK message 1. Capture the
		// global revocation epoch before decrypting; do not resurrect an old
		// attempt if a node was removed/re-added while its identity was hidden.
		epoch, identity := g.b.authEpoch.Load(), g.b.identityEpoch.Load()
		requestProof, err = g.b.verifyNodeRequest(r.TLS, r, q.ExportKeyingMaterial)
		if err == nil {
			defer requestProof.handshake.Close()
			k = requestProof.from
			authenticatedPeer, err = g.peer(k, nil)
			if err == nil {
				stamp := authenticatedPeer.lifecycleStamp()
				attempt = &stamp
				if epoch != g.b.authEpoch.Load() || identity != g.b.identityEpoch.Load() {
					err = errNodeProof
				}
			}
		}
	} else {
		k, err = g.b.factory.verifyHTTP3Authorization(r.TLS, r, q.ExportKeyingMaterial)
	}
	if err != nil || !g.b.peerAllowed(k) {
		deny(http.StatusNotFound)
		return
	}
	peerServerHint, err := parseServerHint(r.Header)
	if err != nil {
		deny(http.StatusBadRequest)
		return
	}
	if r.Header.Get(http3.CapsuleProtocolHeader) != "?1" || len(r.Header.Values(http3.CapsuleProtocolHeader)) != 1 {
		deny(http.StatusBadRequest)
		return
	}
	settings, ok := w.(http3.Settingser)
	if !ok {
		deny(http.StatusInternalServerError)
		return
	}
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case <-settings.ReceivedSettings():
	case <-r.Context().Done():
		return
	case <-timer.C:
		deny(http.StatusRequestTimeout)
		return
	}
	if !settings.Settings().EnableDatagrams || !q.ConnectionState().SupportsDatagrams.Remote {
		deny(http.StatusBadRequest)
		return
	}
	p := authenticatedPeer
	if p == nil {
		p, err = g.peer(k, nil)
		if err != nil {
			deny(http.StatusNotFound)
			return
		}
	}
	if epoch != g.b.authEpoch.Load() || identityEpoch != g.b.identityEpoch.Load() {
		deny(http.StatusNotFound)
		return
	}
	if attempt == nil {
		stamp := p.lifecycleStamp()
		attempt = &stamp
	}
	if attempt != nil && !p.stampValid(*attempt) {
		deny(http.StatusNotFound)
		return
	}
	g.h3.mu.Lock()
	_, occupied := g.h3.tunnels[q]
	ready := make(chan struct{})
	if !occupied {
		g.h3.tunnels[q] = ready
	}
	g.h3.mu.Unlock()
	if occupied {
		deny(http.StatusConflict)
		return
	}
	var readyOnce sync.Once
	publishReady := func() { readyOnce.Do(func() { close(ready) }) }
	defer func() {
		publishReady() // wake waiters on failed admission, too; they recheck the session
		g.h3.mu.Lock()
		delete(g.h3.tunnels, q)
		g.h3.mu.Unlock()
	}()
	repair := g.b.factory.cfg.TCPRepair && r.Header.Get(tcpRepairHeader) == tcpRepairVersion && len(r.Header.Values(tcpRepairHeader)) == 1
	if _, supported := any(q).(opportunisticDatagrams); !supported {
		repair = false
	}
	fragments := r.Header.Get(fragmentHeaderName) == fragmentHeaderValue && len(r.Header.Values(fragmentHeaderName)) == 1
	if resumeRequest {
		// Without a working session, answer in the server's first flight. The
		// single-use ticket was consumed durably before TLS accepted this
		// early data, so the flight cannot be replayed, and only the peer that
		// received the ticket after its full node authentication can read the
		// answer or anything sent on the new channel. Waiting for the client's
		// Finished would add a round trip before the first tunnel packet
		// without adding a check.
		//
		// A working session is different: it must not be displaced by a
		// flight that was captured, withheld and delivered later from another
		// address, and it has no handover reorder window to gain from. It
		// stays in use until the newcomer proves liveness with its Finished.
		if p.hasLiveSession() {
			if err := awaitTLS(r.Context(), q); err != nil {
				return
			}
		}
		if epoch != g.b.authEpoch.Load() || identityEpoch != g.b.identityEpoch.Load() || !p.stampValid(*attempt) {
			deny(http.StatusTooEarly)
			return
		}
	}
	long := wantsLongSession(r.Header)
	if !resumeRequest && g.b.factory.cfg.AutoTrust {
		proof, err := g.b.createNodeReply(requestProof)
		if err != nil {
			deny(http.StatusNotFound)
			return
		}
		w.Header().Set(nodeAuthReply, proof)
	}
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	if repair {
		w.Header().Set(tcpRepairHeader, tcpRepairVersion)
	}
	if g.b.factory.cfg.TCPStreams {
		w.Header().Set(tcpStreamsHeader, "1")
	}
	// Only authenticated CONNECT replies advertise this metadata, never
	// public pages or unauthenticated discovery responses.
	w.Header().Set(serverHintHeader, serverHintValue(g.b.factory.cfg.Server))
	if fragments {
		w.Header().Set(fragmentHeaderName, fragmentHeaderValue)
	}
	if resumeRequest {
		w.Header().Set(resumeReplyHeader, "v1")
	}
	if long {
		w.Header().Set(sessionLifetimeHeader, sessionLifetimeLong)
	}
	if !g.b.factory.cfg.TCPStreams {
		w.Header().Set(earlyDataHeader, "1")
	}
	w.Header().Set(packetSizeHeader, packetSizeValue(g.b.factory.cfg.MaxPacketSize, 0))
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	stream := w.(http3.HTTPStreamer).HTTPStream()
	if !resumeRequest && g.b.factory.cfg.AutoTrust {
		_ = stream.SetDeadline(time.Now().Add(8 * time.Second))
		if err := readNodeFinished(stream, requestProof.handshake, "initiator finished v2"); err != nil || !p.stampValid(*attempt) {
			_ = q.CloseWithError(1, "node confirmation failed")
			return
		}
		if err := writeNodeFinished(stream, requestProof.handshake, "responder finished v2"); err != nil {
			_ = q.CloseWithError(1, "node confirmation failed")
			return
		}
		requestProof.handshake.Close()
		_ = stream.SetDeadline(time.Time{})
	}
	// Full authentication proves the peer with the completed TLS exporter, so
	// TLS must be complete before its channel exists. A resumed peer is proven
	// by its single-use ticket and is installed at once; see above.
	if !resumeRequest {
		if err := awaitTLS(r.Context(), q); err != nil {
			return
		}
	}
	if !p.stampValid(*attempt) {
		q.CloseWithError(1, "peer authorization changed")
		return
	}
	channel := newHTTP3Channel(g, q, stream, stream, fragments)
	channel.enableTCPRepair(repair)
	session := p.installBoundChannel(q, false, channel, attempt, peerServerHint)
	if session == nil || session.q != q {
		return
	}
	session.longLived.Store(long)
	peerMax, peerProven := parsePacketSize(r.Header)
	session.peerPacketSize.Store(uint32(peerMax))
	session.provenPacketSize.Store(uint32(peerProven))
	publishReady()
	p.rememberServerHint(session, peerServerHint)
	g.b.counters.HTTP3Tunnels.Add(1)
	if resumeRequest {
		// A replacement ticket is issued only by a completed handshake and
		// under the policy that is current at that moment.
		if err := awaitTLS(r.Context(), q); err != nil {
			return
		}
		if epoch != g.b.authEpoch.Load() || identityEpoch != g.b.identityEpoch.Load() || !p.stampValid(*attempt) {
			q.CloseWithError(1, "peer authorization changed")
			return
		}
	}
	pin := resume.Pin
	if !resumeRequest {
		if g.b.factory.cfg.AutoTrust {
			pin = requestProof.pin
		} else if peer, ok := g.b.factory.peers[k]; ok {
			pin = peer.pin
		}
	} else {
		g.b.counters.ZeroRTTAccepted.Add(1)
	}
	g.b.issueAuthorizedTicket(q, resumeIdentity{Local: g.b.localNodeKey(), Peer: k, Pin: pin}, *attempt, epoch)

	// The request stream, not an unrelated raw QUIC receive loop, owns the tunnel.
	select {
	case <-q.Context().Done():
	case <-r.Context().Done():
		_ = q.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "request closed")
	case <-g.ctx.Done():
	}
}

// cancelProvisional closes a blocked CONNECT when its dial ends. Stop it
// before transferring the connection to the session or the caller's later
// cancellation would close a live shared tunnel.
func cancelProvisional(ctx context.Context, q *quic.Conn) func() bool {
	return context.AfterFunc(ctx, func() {
		_ = q.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestCanceled), "CONNECT canceled")
	})
}

func (p *peer) openHTTP3Context(ctx context.Context, q *quic.Conn, setup *connectionSetupStats, attempt lifecycleStamp) (_ *session, reterr error) {
	stageStarted := time.Now()
	setup.Stage = "settings"
	defer func() {
		if setup.Stage == "settings" {
			setup.SettingsMicros = time.Since(stageStarted).Microseconds()
		} else {
			setup.AuthMicros = time.Since(stageStarted).Microseconds()
		}
		if reterr != nil {
			p.g.b.counters.HandshakeErrors.Add(1)
			_ = q.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeMessageError), "CONNECT-IP failed")
		}
	}()
	client := (&http3.Transport{EnableDatagrams: true, MaxResponseHeaderBytes: 16 << 10, DisableCompression: true}).NewClientConn(q)
	stop := cancelProvisional(ctx, q)
	defer stop()
	select {
	case <-client.ReceivedSettings():
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-q.Context().Done():
		return nil, context.Cause(q.Context())
	}
	s := client.Settings()
	if !s.EnableDatagrams || !s.EnableExtendedConnect {
		return nil, errors.New("HTTP/3 peer did not negotiate DATAGRAM and Extended CONNECT")
	}
	setup.SettingsMicros = time.Since(stageStarted).Microseconds()
	stageStarted = time.Now()
	setup.Stage = "authentication"
	// Bound the wait for the peer to grant bidirectional stream credit too.
	// OpenRequestStream uses this context only while opening; the returned
	// stream remains alive after the temporary handshake context is canceled.
	stream, err := client.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline() // getSessionContext bounds the entire dial
	_ = stream.SetDeadline(deadline)
	u := p.cfg.http3URL
	req := &http.Request{Method: httpm.CONNECT, Proto: "connect-ip", Host: u.Host, URL: u, Header: http.Header{http3.CapsuleProtocolHeader: []string{"?1"}, fragmentHeaderName: []string{fragmentHeaderValue}}}
	if p.g.b.factory.cfg.TCPRepair && supportsTCPRepair(q) {
		req.Header.Set(tcpRepairHeader, tcpRepairVersion)
	}
	tlsState := q.ConnectionState().TLS
	var proof string
	var requestProof nodeProof
	// Once the session is installed, the capsule reader owns the node
	// handshake; until then it is released when this function returns.
	closeHandshake := func() {}
	handshakeTransferred := false
	if p.g.b.factory.cfg.AutoTrust {
		proof, requestProof, err = p.g.b.createNodeRequest(p.cfg.key, &tlsState, req, q.ExportKeyingMaterial)
		if err != nil {
			return nil, err
		}
		closeHandshake = sync.OnceFunc(requestProof.handshake.Close)
		defer func() {
			if !handshakeTransferred {
				closeHandshake()
			}
		}()
	} else {
		proof, err = p.g.b.factory.http3Authorization(&tlsState, req, q.ExportKeyingMaterial)
		if err != nil {
			return nil, err
		}
	}
	req.Header.Set("Authorization", proof)
	req.Header.Set(serverHintHeader, serverHintValue(p.g.b.factory.cfg.Server))
	req.Header.Set(sessionLifetimeHeader, sessionLifetimeLong)
	cache := p.g.b.clientSessionCache(p.cfg.key)
	req.Header.Set(packetSizeHeader, packetSizeValue(p.g.b.factory.cfg.MaxPacketSize, uint16(cache.packetSize.Load())))
	if err := stream.SendRequestHeader(req); err != nil {
		return nil, err
	}
	response, err := stream.ReadResponse()
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK || response.Header.Get(http3.CapsuleProtocolHeader) != "?1" {
		if p.g.b.factory.cfg.AutoTrust {
			return nil, fmt.Errorf("HTTP/3 node authentication rejected (HTTP %d); both peers must enable node-key authentication and remain authorized", response.StatusCode)
		}
		return nil, fmt.Errorf("CONNECT-IP rejected with HTTP %d or missing Capsule-Protocol", response.StatusCode)
	}
	var peerServerHint uint32
	if p.g.b.factory.cfg.AutoTrust {
		peerServerHint, err = p.g.b.verifyNodeReply(requestProof, &tlsState, response.Header)
	} else {
		peerServerHint, err = parseServerHint(response.Header)
	}
	if err != nil {
		return nil, err
	}
	fragments := response.Header.Get(fragmentHeaderName) == fragmentHeaderValue && len(response.Header.Values(fragmentHeaderName)) == 1
	channel := newHTTP3Channel(p.g, q, stream, stream, fragments)
	p.g.b.clientSessionCache(p.cfg.key).remember(response.Header, fragments, client.Settings())
	if p.g.b.factory.cfg.AutoTrust {
		if err := writeNodeFinished(stream, requestProof.handshake, "initiator finished v2"); err != nil {
			return nil, err
		}
		// The reply verified above already proves the responder holds its
		// node key and derived this handshake. Its closing confirmation adds
		// no authentication for the initiator, so do not spend a round trip
		// waiting for it before the first tunnel packet: the capsule reader
		// consumes and checks it when it arrives, ahead of any capsule.
		handshake := requestProof.handshake
		channel.preamble = func(r io.Reader) error {
			defer closeHandshake()
			if err := readNodeFinished(r, handshake, "responder finished v2"); err != nil {
				return err
			}
			return stream.SetDeadline(time.Time{})
		}
	}
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Only the responder confirmation may outlive the caller's deadline.
	if channel.preamble != nil {
		_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	} else {
		_ = stream.SetDeadline(time.Time{})
	}
	channel.enableTCPRepair(p.g.b.factory.cfg.TCPRepair && response.Header.Get(tcpRepairHeader) == tcpRepairVersion && len(response.Header.Values(tcpRepairHeader)) == 1)
	channel.client = client
	channel.tcpStreams = response.Header.Get(tcpStreamsHeader) == "1" && len(response.Header.Values(tcpStreamsHeader)) == 1
	session := p.installBoundChannel(q, true, channel, &attempt, peerServerHint)
	if session == nil {
		return nil, net.ErrClosed
	}
	if session.q == q {
		// Only an installed channel starts its capsule reader.
		handshakeTransferred = channel.preamble != nil
		session.longLived.Store(wantsLongSession(response.Header))
		cache.usePacketSize(session, response.Header)
		p.rememberServerHint(session, peerServerHint)
	}
	p.g.b.counters.HTTP3Tunnels.Add(1)
	setup.Stage = "established"
	return session, nil
}
