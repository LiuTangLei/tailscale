// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/LiuTangLei/wireguard-go/conn"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/clientmetric"
)

var metricSendDERPQueueWait = clientmetric.NewCounter("magicsock_send_derp_queue_wait")
var metricSendDERPQueueWaitNS = clientmetric.NewCounter("magicsock_send_derp_queue_wait_ns")

// A QUIC batch borrows immutable datagrams with no headroom. WireGuard
// callers supply a writable Geneve prefix in every buffer.
type sendBatch struct {
	ctx    context.Context // nil for non-blocking DERP admission
	buffs  [][]byte
	offset int
	quic   bool
}

const (
	maxQUICBatchSize = 32
	maxQUICPayload   = 2048 - packet.GeneveFixedHeaderLength
)

// SendQUICBatch sends up to 32 already-paced datagrams to one peer. Both the
// descriptors and the payloads are borrowed read-only until return. A nil ctx
// uses Send's non-blocking relay semantics. A failed batch may be partially sent.
func (c *Conn) SendQUICBatch(ctx context.Context, buffs [][]byte, ep conn.Endpoint) error {
	if len(buffs) == 0 {
		return nil
	}
	if len(buffs) > maxQUICBatchSize {
		return errors.New("magicsock: QUIC batch too large")
	}
	for _, b := range buffs {
		if len(b) > maxQUICPayload {
			return errors.New("magicsock: QUIC datagram too large")
		}
	}
	return c.sendTo(0, ep, sendBatch{ctx: ctx, buffs: buffs, quic: true})
}

func (c *Conn) sendDERPWithContext(ctx context.Context, addr netip.AddrPort, peer key.NodePublic, packet []byte) (bool, error) {
	ch, writerDone := c.derpWriteChanForRegionWithDone(tailcfg.DERPRegionID(addr.Port()), peer)
	if ch == nil {
		metricSendDERPErrorChan.Add(1)
		return false, errNoUDPOrDERP
	}
	request := derpWriteRequest{addr, peer, bytes.Clone(packet), false}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	select {
	case ch <- request:
		metricSendDERPQueued.Add(1)
		return true, nil
	default:
	}
	metricSendDERPQueueWait.Add(1)
	start := time.Now()
	defer func() { metricSendDERPQueueWaitNS.Add(int64(time.Since(start))) }()
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-c.donec:
		return false, errConnClosed
	case <-writerDone:
		return false, errConnClosed
	case ch <- request:
		metricSendDERPQueued.Add(1)
		return true, nil
	}
}
