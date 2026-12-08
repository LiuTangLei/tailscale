// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package localapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"tailscale.com/ipn"
	"tailscale.com/util/httpm"
	"tailscale.com/wgengine/transportprofile"
)

func (h *Handler) servePacketTransport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != httpm.GET && r.Method != httpm.POST {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if (r.Method == httpm.GET && !h.PermitRead && !h.PermitWrite) || (r.Method == httpm.POST && !h.PermitWrite) {
		http.Error(w, "transport configuration access denied", http.StatusForbidden)
		return
	}
	var status ipn.TransportControlStatus
	var err error
	if r.Method == httpm.GET {
		status, err = h.b.TransportStatus()
	} else {
		var req ipn.TransportControlRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "invalid transport request", http.StatusBadRequest)
			return
		}
		if dec.Decode(new(any)) != io.EOF {
			http.Error(w, "expected one transport request", http.StatusBadRequest)
			return
		}
		status, err = h.b.ConfigureTransport(r.Context(), req)
	}
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, transportprofile.ErrConflict) {
			code = http.StatusConflict
		}
		http.Error(w, err.Error(), code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(status)
}

// servePacketTransportDiagnostics exposes the same sanitized running-carrier
// snapshot used by tsnet. Inspection never stages a profile or restarts an engine.
func (h *Handler) servePacketTransportDiagnostics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != httpm.GET {
		w.Header().Set("Allow", httpm.GET)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.PermitRead && !h.PermitWrite {
		http.Error(w, "transport diagnostics access denied", http.StatusForbidden)
		return
	}
	stats, err := h.b.PacketTransportDiagnostics()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}
