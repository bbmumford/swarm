// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"errors"
	"testing"

	"github.com/ORBTR/aether"
)

// swarm offers exactly one entry, swarm.frames at FramesVersion, required, and
// aether takes it as a valid application entry.
func TestWireVersionsOfferSwarmFramesRequired(t *testing.T) {
	got := WireVersions()
	if len(got) != 1 {
		t.Fatalf("WireVersions() = %v, want one entry", got)
	}
	e := got[0]
	if e.Name != "swarm.frames" {
		t.Errorf("entry named %q, want swarm.frames", e.Name)
	}
	if len(e.Versions) != 1 || e.Versions[0] != FramesVersion {
		t.Errorf("entry versions %v, want [%d]", e.Versions, FramesVersion)
	}
	if !e.Required {
		t.Error("swarm.frames is optional; a peer whose frames differ would be admitted")
	}
	if _, err := aether.LocalWireVersions(got); err != nil {
		t.Fatalf("aether refuses the entry as an offer: %v", err)
	}
}

// Two builds whose FramesVersion differs choose no common swarm.frames, so the
// negotiation every handshake runs refuses them with a mismatch naming the
// entry; two builds of the same version choose it.
func TestBuildsWhoseFramesDifferAreRefused(t *testing.T) {
	local, err := aether.LocalWireVersions(WireVersions())
	if err != nil {
		t.Fatal(err)
	}
	other := WireVersions()
	other[0].Versions = []uint16{FramesVersion + 1}
	peer, err := aether.LocalWireVersions(other)
	if err != nil {
		t.Fatal(err)
	}
	_, err = aether.ChooseWireVersions(local, peer)
	var me *aether.WireVersionMismatchError
	if !errors.Is(err, aether.ErrWireVersionMismatch) || !errors.As(err, &me) || me.Name != WireVersionFrames {
		t.Fatalf("FramesVersion %d against %d: err = %v, want a mismatch naming swarm.frames", FramesVersion, FramesVersion+1, err)
	}

	set, err := aether.ChooseWireVersions(local, local)
	if err != nil {
		t.Fatalf("two builds of one version: %v", err)
	}
	if v, ok := set.Version(WireVersionFrames); !ok || v != FramesVersion {
		t.Fatalf("two builds of one version chose swarm.frames %d (%v), want %d", v, ok, FramesVersion)
	}
}
