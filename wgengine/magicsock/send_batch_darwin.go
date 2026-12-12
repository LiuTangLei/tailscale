// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build darwin && !ios

package magicsock

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
	"tailscale.com/types/nettype"
)

// Darwin's msghdr_x is an msghdr followed by a size_t (unused on send).
// See XNU bsd/sys/socket_private.h and bsd/kern/uipc_syscalls.c:sendmsg_x.
type msgHeaderX struct {
	unix.Msghdr
	dataLen uintptr
}

type darwinSendVector struct {
	headers [maxQUICBatchSize]msgHeaderX
	vec     [maxQUICBatchSize]unix.Iovec
	v4      unix.RawSockaddrInet4
	v6      unix.RawSockaddrInet6
}

var darwinSendVectors = sync.Pool{New: func() any { return new(darwinSendVector) }}

// writeDirectQUIC submits only already-paced, direct packets. No timer or
// second socket. A positive result covers a prefix that must never be replayed.
func writeDirectQUIC(ctx context.Context, pc nettype.PacketConn, dst netip.AddrPort, packets [][]byte) (int, error) {
	udp, ok := pc.(*net.UDPConn)
	if !ok || !dst.IsValid() || dst.Addr().Zone() != "" || dst.Addr().Is4In6() {
		return 0, nil
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return 0, err
	}
	b := darwinSendVectors.Get().(*darwinSendVector)
	defer func() {
		clear(b.vec[:len(packets)])
		darwinSendVectors.Put(b)
	}()
	var name *byte
	var size uint32
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], dst.Port())
	if dst.Addr().Is4() {
		b.v4 = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Port: binary.NativeEndian.Uint16(port[:]), Addr: dst.Addr().As4()}
		name, size = &b.v4.Len, unix.SizeofSockaddrInet4
	} else {
		b.v6 = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Port: binary.NativeEndian.Uint16(port[:]), Addr: dst.Addr().As16()}
		name, size = &b.v6.Len, unix.SizeofSockaddrInet6
	}
	for i, p := range packets {
		b.vec[i] = unix.Iovec{Base: unsafe.SliceData(p), Len: uint64(len(p))}
		b.headers[i].Msghdr = unix.Msghdr{Name: name, Namelen: size, Iov: &b.vec[i], Iovlen: 1}
	}
	sent := 0
	var sendErr error
	err = raw.Write(func(fd uintptr) bool {
		for sent < len(packets) {
			if ctx != nil && ctx.Err() != nil {
				sendErr = ctx.Err()
				return true
			}
			n, _, errno := unix.Syscall6(unix.SYS_SENDMSG_X, fd, uintptr(unsafe.Pointer(&b.headers[sent])), uintptr(len(packets)-sent), 0, 0, 0)
			switch errno {
			case 0:
				if n == 0 || n > uintptr(len(packets)-sent) {
					sendErr = io.ErrShortWrite
					return true
				}
				sent += int(n)
			case unix.EINTR:
				continue
			case unix.EAGAIN:
				return false
			case unix.ENOSYS, unix.EOPNOTSUPP:
				return true
			default:
				sendErr = errno
				return true
			}
		}
		return true
	})
	if err != nil {
		return sent, err
	}
	return sent, sendErr
}
