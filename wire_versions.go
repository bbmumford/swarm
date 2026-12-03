// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import "github.com/ORBTR/aether"

// WireVersionFrames names swarm's frame protocol in an aether session's wire
// version offer: the pb.Frame envelope and every kind it carries (eager push,
// IHAVE, GRAFT, PRUNE, merkle probes and ranges, keepalives, content fetches
// the IBLT exchange, and topic requests and their answers), with what each
// kind means to the node that reads it.
const WireVersionFrames = "swarm.frames"

// FramesVersion is the swarm.frames version this build speaks. It changes with
// every change to pb.Frame or to what a node does with any of its kinds,
// because pb.Frame carries no version of its own: a node that reads a frame
// kind it does not know, or reads a known kind another way, drops it without
// an answer, and only the handshake's refusal tells the two nodes apart.
const FramesVersion uint16 = 2

// WireVersions returns the entry swarm adds to the wire version offer of every
// session a Transport carries frames over: swarm.frames at FramesVersion,
// required, so aether refuses a peer whose frames differ with
// aether.ErrWireVersionMismatch naming swarm.frames before any stream opens. A
// transport that carries swarm frames puts it on its sessions' offer beside
// its own entries.
func WireVersions() aether.WireVersions {
	return aether.WireVersions{{Name: WireVersionFrames, Versions: []uint16{FramesVersion}, Required: true}}
}
