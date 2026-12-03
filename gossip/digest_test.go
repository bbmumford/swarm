// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
)

// TestBucketDigestWriteRead round-trips the G2B frame for N ∈ {1, 64, 256},
// including the N=256 case that exercises the wire-byte-0 sentinel.
func TestBucketDigestWriteRead(t *testing.T) {
	for _, n := range []int{1, 64, 256} {
		n := n
		t.Run(fmt.Sprintf("N=%d", n), func(t *testing.T) {
			buckets := make([]uint64, n)
			for i := range buckets {
				buckets[i] = uint64(i)*0x0101010101010101 + 0xABCD
			}
			flags := uint16(0x55AA)

			server, client := net.Pipe()
			defer func() { _ = server.Close() }()
			defer func() { _ = client.Close() }()

			errc := make(chan error, 1)
			go func() { errc <- WriteBucketDigest(client, buckets, flags) }()

			var magicBuf [2]byte
			if _, err := io.ReadFull(server, magicBuf[:]); err != nil {
				t.Fatalf("read magic: %v", err)
			}
			if m := binary.BigEndian.Uint16(magicBuf[:]); m != DigestBucketMagic {
				t.Fatalf("magic: got 0x%04X, want 0x%04X", m, DigestBucketMagic)
			}
			gotBuckets, gotFlags, err := ReadBucketDigestBody(server)
			if err != nil {
				t.Fatalf("ReadBucketDigestBody: %v", err)
			}
			if err := <-errc; err != nil {
				t.Fatalf("WriteBucketDigest: %v", err)
			}
			if gotFlags != flags {
				t.Errorf("flags: got 0x%04X, want 0x%04X", gotFlags, flags)
			}
			if len(gotBuckets) != n {
				t.Fatalf("bucket count: got %d, want %d", len(gotBuckets), n)
			}
			for i := range buckets {
				if gotBuckets[i] != buckets[i] {
					t.Fatalf("bucket[%d]: got %016x, want %016x", i, gotBuckets[i], buckets[i])
				}
			}
		})
	}
}

// WriteBucketDigest must reject a bucket count outside [1, maxDigestBuckets]
// before touching the connection.
func TestBucketDigestRejectsBadCount(t *testing.T) {
	_, client := net.Pipe()
	defer func() { _ = client.Close() }()
	if err := WriteBucketDigest(client, nil, 0); err == nil {
		t.Error("WriteBucketDigest(0 buckets) must error")
	}
	if err := WriteBucketDigest(client, make([]uint64, maxDigestBuckets+1), 0); err == nil {
		t.Errorf("WriteBucketDigest(%d buckets) must error", maxDigestBuckets+1)
	}
}

// The G2B magic must be 0x4742 and distinct from every other gossip frame magic.
func TestDigestBucketMagic_NoCollision(t *testing.T) {
	if DigestBucketMagic != 0x4742 {
		t.Errorf("DigestBucketMagic: got 0x%04X, want 0x4742 (GB)", DigestBucketMagic)
	}
	others := map[string]uint16{
		"GossipMagic":    GossipMagic,
		"PullMagic":      PullMagic,
		"ReconcileMagic": ReconcileMagic,
		"SnapshotMagic":  SnapshotMagic,
	}
	for name, m := range others {
		if DigestBucketMagic == m {
			t.Errorf("DigestBucketMagic collides with %s: 0x%04X", name, m)
		}
	}
}
