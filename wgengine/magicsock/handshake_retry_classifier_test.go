// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestHandshakeRetryUsesActiveWireFormat(t *testing.T) {
	c := newConn(t.Logf)
	const headroom = 8
	standard := make([]byte, headroom+1348)
	binary.LittleEndian.PutUint32(standard[headroom:], 1|1<<31)
	if !c.batchContainsHandshakeRetry([][]byte{standard}, headroom) {
		t.Fatal("standard WireGuard retry was not mirrored")
	}
	// AWG's leading bytes can be random padding. The device classifier must
	// own their interpretation instead of reading the standard header bit.
	wire := []byte{0x55, 0x66, 0x77, 0x12}
	encoded := append(make([]byte, headroom), wire...)
	c.SetPacketIsRetry(func(packet []byte) bool { return bytes.Equal(packet, wire) })
	if c.batchContainsHandshakeRetry([][]byte{standard}, headroom) {
		t.Fatal("random AWG padding was mistaken for a retry header")
	}
	if !c.batchContainsHandshakeRetry([][]byte{standard, encoded}, headroom) {
		t.Fatal("AWG retry classifier was not used for the full batch")
	}
	if !bytes.Equal(encoded[headroom:], wire) {
		t.Fatal("classification changed the packet")
	}
	c.SetPacketIsRetry(nil)
	if !c.batchContainsHandshakeRetry([][]byte{standard}, headroom) {
		t.Fatal("reset did not restore standard WireGuard classification")
	}
}
