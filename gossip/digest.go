// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
)

// Bucketed digest exchange (GB). When two peers' G1 cache fingerprints differ
// and both negotiated the bucket-digest reconciliation profile, one GB round
// localises the divergence to a few key-prefix buckets, and the responder
// serves only those buckets' records on the next G1, instead of the whole set.
//
// Wire format: [2-byte magic 0x4742][2-byte flags][1-byte bucketCount][bucketCount × 8-byte BE digest]
//
// bucketCount is a u8 whose value 0 on the wire denotes 256 buckets (the cap),
// so the single byte carries the full [1, maxDigestBuckets] range and the field
// structurally bounds the frame — a peer can never request more than 256
// buckets, so there is no oversize case to reject.
const DigestBucketMagic uint16 = 0x4742 // "GB"
const maxDigestBuckets = 256            // hard cap; bounds the frame to 256*8 + hdr bytes

// WriteBucketDigest writes a G2B frame carrying one 64-bit digest per bucket.
// len(buckets) must be in [1, maxDigestBuckets]; 256 is encoded as the wire
// byte 0 (the u8 field's sentinel for the cap).
func WriteBucketDigest(conn net.Conn, buckets []uint64, flags uint16) error {
	n := len(buckets)
	if n < 1 || n > maxDigestBuckets {
		return fmt.Errorf("digest: bucket count %d out of range [1,%d]", n, maxDigestBuckets)
	}
	buf := make([]byte, 5+n*8)
	binary.BigEndian.PutUint16(buf[0:2], DigestBucketMagic)
	binary.BigEndian.PutUint16(buf[2:4], flags)
	buf[4] = byte(n) // 256 wraps to 0 — the documented sentinel
	off := 5
	for _, b := range buckets {
		binary.BigEndian.PutUint64(buf[off:off+8], b)
		off += 8
	}
	_, err := conn.Write(buf)
	return err
}

// ErrDigestBucketCount is the refusal of a G2B frame whose bucket count lies
// outside the bounds its reader accepts. errors.Is matches it on a
// *DigestBucketCountError.
var ErrDigestBucketCount = errors.New("digest: bucket count outside the accepted bounds")

// DigestBucketCountError names the count a G2B frame declared and the bounds
// ReadBucketDigestBodyIn refused it against.
type DigestBucketCountError struct {
	Count, Min, Max int
}

func (e *DigestBucketCountError) Error() string {
	return fmt.Sprintf("%v: %d buckets, accepted [%d,%d]", ErrDigestBucketCount, e.Count, e.Min, e.Max)
}

// Is lets errors.Is(err, ErrDigestBucketCount) match.
func (e *DigestBucketCountError) Is(target error) bool { return target == ErrDigestBucketCount }

// ReadBucketDigestBody reads a G2B frame after the 2-byte magic has already been
// consumed by the multiplexer, accepting every count the field carries. The
// wire byte 0 decodes to 256 buckets (the cap), so the returned slice length is
// always in [1, maxDigestBuckets].
func ReadBucketDigestBody(r io.Reader) (buckets []uint64, flags uint16, err error) {
	return ReadBucketDigestBodyIn(r, 1, maxDigestBuckets)
}

// ReadBucketDigestBodyIn reads a G2B frame body like ReadBucketDigestBody and
// refuses, with a *DigestBucketCountError, a declared count outside [min, max]
// before it allocates or reads the bucket values, so a peer cannot make the
// reader buffer a body its reconciliation profile does not admit. The
// bucketDigestHandler reads requests with the bounds WithDigestBucketBounds
// set; a requester reads the reply with min = max = the count it sent, so the
// two sides never compare digests over different bucket partitions. On a
// refusal the body stays unread and the stream is no longer aligned.
func ReadBucketDigestBodyIn(r io.Reader, min, max int) (buckets []uint64, flags uint16, err error) {
	var hdr [3]byte // flags(2) + bucketCount(1)
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, fmt.Errorf("digest: read bucket header: %w", err)
	}
	flags = binary.BigEndian.Uint16(hdr[0:2])
	n := int(hdr[2])
	if n == 0 {
		n = maxDigestBuckets // sentinel: 0 on the wire == 256 buckets
	}
	if n < min || n > max {
		return nil, flags, &DigestBucketCountError{Count: n, Min: min, Max: max}
	}
	body := make([]byte, n*8)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, 0, fmt.Errorf("digest: read bucket body: %w", err)
	}
	buckets = make([]uint64, n)
	for i := 0; i < n; i++ {
		buckets[i] = binary.BigEndian.Uint64(body[i*8 : i*8+8])
	}
	return buckets, flags, nil
}
