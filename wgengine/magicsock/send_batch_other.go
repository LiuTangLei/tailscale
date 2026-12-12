// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !darwin || ios

package magicsock

import (
	"context"
	"net/netip"

	"tailscale.com/types/nettype"
)

func writeDirectQUIC(context.Context, nettype.PacketConn, netip.AddrPort, [][]byte) (int, error) {
	return 0, nil
}
