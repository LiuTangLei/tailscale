// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailscaleroot

import (
	"os"
	"testing"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

func TestGoMod(t *testing.T) {
	goMod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	f, err := modfile.Parse("go.mod", goMod, nil)
	if err != nil {
		t.Fatal(err)
	}
	// This fork uses published QUIC and uTLS releases with their upstream
	// import paths. Require these exact pins, rejecting local directories,
	// unversioned modules, version-specific overrides and other replacements.
	wantReplacements := map[module.Version]module.Version{
		{Path: "github.com/quic-go/quic-go"}: {
			Path: "github.com/LiuTangLei/quic-go", Version: "v0.66.0-quic.1",
		},
		{Path: "github.com/refraction-networking/utls"}: {
			Path: "github.com/LiuTangLei/utls", Version: "v1.8.3-quic.1",
		},
	}
	for _, r := range f.Replace {
		want, ok := wantReplacements[r.Old]
		if !ok || r.New != want {
			t.Errorf("unexpected replacement %s@%s => %s@%s", r.Old.Path, r.Old.Version, r.New.Path, r.New.Version)
		}
		delete(wantReplacements, r.Old)
	}
	for old, replacement := range wantReplacements {
		t.Errorf("missing replacement %s => %s@%s", old.Path, replacement.Path, replacement.Version)
	}
}
