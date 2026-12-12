// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js && !wasm && !plan9

package magicsock

import (
	"errors"
	"runtime"
	"syscall"
)

// Box the syscall errors once for errors.Is.
var (
	errHOSTUNREACH error = syscall.EHOSTUNREACH
	errNETUNREACH  error = syscall.ENETUNREACH
)

// isBadEndpointErr checks if err is one which is known to report that an
// endpoint can no longer be sent to. It is not exhaustive, and for unknown
// errors always reports false.
func isBadEndpointErr(err error) bool {
	if errors.Is(err, errHOSTUNREACH) || errors.Is(err, errNETUNREACH) {
		return true
	}
	// The Windows syscall package's POSIX values differ from Winsock.
	const wsaHostUnreach, wsaNetUnreach = syscall.Errno(10065), syscall.Errno(10051)
	return runtime.GOOS == "windows" && (errors.Is(err, wsaHostUnreach) || errors.Is(err, wsaNetUnreach))
}
