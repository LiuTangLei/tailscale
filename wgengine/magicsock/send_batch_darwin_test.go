// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package magicsock

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestDarwinDirectQUICVector(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				ip = net.IPv6loopback
			}
			uc, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
			if err != nil {
				t.Fatal(err)
			}
			defer uc.Close()
			dst := uc.LocalAddr().(*net.UDPAddr).AddrPort()
			uc.SetDeadline(time.Now().Add(3 * time.Second))
			packets := make([][]byte, maxQUICBatchSize)
			for i := range packets {
				packets[i] = bytes.Repeat([]byte{byte(i)}, 100+i)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if n, err := writeDirectQUIC(ctx, uc, dst, packets); n != 0 || !errors.Is(err, context.Canceled) {
				t.Fatalf("cancelled: %d, %v", n, err)
			}
			if n, err := writeDirectQUIC(nil, uc, dst, packets); n != len(packets) || err != nil {
				t.Fatalf("sent: %d, %v", n, err)
			}
			buf := make([]byte, 1500)
			for i, p := range packets {
				n, _, err := uc.ReadFromUDPAddrPort(buf)
				if err != nil || !bytes.Equal(p, buf[:n]) {
					t.Fatalf("packet %d: %d, %v", i, n, err)
				}
			}
		})
	}
}
