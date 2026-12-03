// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import "time"

// StateStore is the read/write surface the exchange driver reads and writes
// during G1 exchanges and digest probes. Consumers implement it by wrapping
// their authoritative record store.
//
// Records are opaque byte slices to the driver — the
// consumer's G1Codec handles (de)serialisation at the exchange
// boundary. Apply is the single ingest point for both G1 responses
// and G3 rumors so merge semantics live in one place.
type StateStore interface {
	// Fingerprint returns a 64-bit summary of current state. Used by
	// G2 digest probes — equality means both sides agree on every
	// record and the follow-up G1 can be skipped. Must change on any
	// mutation to avoid false-positive matches.
	Fingerprint() uint64

	// Snapshot returns every live record as opaque bytes. Called by
	// the initiator when no per-peer watermark is available and by
	// the responder on forced full-sync cycles.
	Snapshot() [][]byte

	// Delta returns records mutated since the given time. A zero
	// time is equivalent to Snapshot. Implementations may return the
	// full snapshot when they can't cheaply compute a delta — the
	// initiator tolerates over-sending.
	Delta(since time.Time) [][]byte

	// Apply ingests a single inbound record. Merge/tombstone/LWW
	// resolution is the consumer's responsibility; the driver
	// hands over the bytes and trusts the return for success
	// counting.
	Apply(data []byte) error
}

// FingerprintProvider is implemented by any StateStore whose entire
// state reduces to a single 64-bit fingerprint (fast equality probe
// before a full G1 exchange). When a consumer's store satisfies this
// interface AND the consumer registers the default G2 handler, peers
// can skip the full G1 exchange when fingerprints match.
type FingerprintProvider interface {
	Fingerprint() uint64
}

// BucketFingerprintProvider is the second-level diff source: a StateStore that
// can partition its key set into `buckets` buckets and return a per-bucket XOR
// digest. Invariant: XOR(BucketDigest(n)) == Fingerprint(). When a store
// satisfies this AND the scalar G2 probe finds a mismatch, the digest handler
// escalates to a bucket exchange so the divergence localises to a few buckets
// instead of dumping the whole cache. Optional — a store with only Fingerprint
// keeps the scalar-only G2 path.
type BucketFingerprintProvider interface {
	BucketDigest(buckets uint16) []uint64
}

// BucketRecordsProvider is the optional StateStore extension that serves the
// bucket-scoped follow-up: it returns the serialized records whose key falls in
// one of the wanted buckets (want[i]==true selects bucket i), over the same
// bucket partition BucketDigest uses. When a G2B exchange localises a peer's
// divergence, the G1 handler serves RecordsInBuckets(N, diverging) instead of a
// full Snapshot/Delta. Optional — a store without it always full-syncs.
type BucketRecordsProvider interface {
	RecordsInBuckets(buckets uint16, want []bool) [][]byte
}
