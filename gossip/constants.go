// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

// Every gossip frame opens with a 2-byte big-endian magic naming its kind, and
// no two kinds share one: a stream's reader dispatches on the magic before it
// reads a length, so a shared value would hand one frame's bytes to another
// kind's decoder. The values 0x4732, 0x4733 and 0x4735 are taken by no frame.

// GossipMagic opens a G1 exchange frame: [magic][4-byte big-endian length]
// [envelope]. A zero length is a keepalive with no body and no reply.
const GossipMagic uint16 = 0x4731 // "G1"

// ReconcileMagic opens a G4 set-reconciliation frame, which travels only on a
// session whose negotiated wire versions chose a reconciliation profile.
const ReconcileMagic uint16 = 0x4734 // "G4"

// SnapshotMagic opens a G6 cold-start snapshot frame: a manifest, then its
// shards.
const SnapshotMagic uint16 = 0x4736 // "G6"
