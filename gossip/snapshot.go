// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// SnapshotHeaderSize is the fixed prefix of a G6 frame: the 2-byte magic and
// the 4-byte body length. The body is one kind byte, then the kind's bytes.
const SnapshotHeaderSize = 6

// SnapshotMaxPayload bounds a G6 body, kind byte included: a manifest or one
// shard chunk. The snapshot driver splits a shard into chunks within it.
const SnapshotMaxPayload uint32 = 1 << 20

// SnapshotBatchMaxRecords is the most records one shard chunk can carry: a
// chunk rides in one G6 body of at most SnapshotMaxPayload bytes, and each
// record of its batch takes at least its 4-byte length after the batch's
// 4-byte count. A driver reads a chunk's batch under this bound, so a codec
// whose chunk body is larger than its frame still cannot size an allocation
// past what one frame carries.
const SnapshotBatchMaxRecords = (uint64(SnapshotMaxPayload) - 4) / 4

// ErrSnapshotBatchMalformed is the refusal of a record batch
// ([count][len][record]...) whose count passes what its bytes can hold or the
// bound it is read under, or one of whose records runs past its bytes.
// DecodeRecordBatch returns it, wrapped, before allocating anything for the
// declared records, and no record of a refused batch is applied.
var ErrSnapshotBatchMalformed = errors.New("gossip: snapshot record batch is malformed")

// SnapshotFrameKind is the kind byte opening every G6 body.
type SnapshotFrameKind uint8

const (
	// SnapshotKindManifestRequest asks a neighbour for its current snapshot
	// manifest. Body: empty.
	SnapshotKindManifestRequest SnapshotFrameKind = 0x10
	// SnapshotKindManifest answers with the manifest: HLC, fingerprint,
	// record count, total bytes and the shard layout.
	SnapshotKindManifest SnapshotFrameKind = 0x11
	// SnapshotKindShardRequest asks for one shard (a hash-prefix bucket).
	// Body: [shard_index][shard_count].
	SnapshotKindShardRequest SnapshotFrameKind = 0x12
	// SnapshotKindShard carries one chunk of a shard: chunk index, chunk
	// count and record bytes; the receiver reassembles, then erasure-decodes
	// across shards.
	SnapshotKindShard SnapshotFrameKind = 0x13
)

// WriteSnapshotFrame writes one G6 frame: magic, length, kind, body. A body
// whose length with the kind byte passes SnapshotMaxPayload is refused before
// anything is written.
func WriteSnapshotFrame(w io.Writer, kind SnapshotFrameKind, body []byte) error {
	if uint32(len(body)+1) > SnapshotMaxPayload {
		return fmt.Errorf("snapshot: payload too large (%d > %d)", len(body)+1, SnapshotMaxPayload)
	}
	hdr := make([]byte, SnapshotHeaderSize)
	binary.BigEndian.PutUint16(hdr[0:2], SnapshotMagic)
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(body)+1))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if _, err := w.Write([]byte{byte(kind)}); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := w.Write(body); err != nil {
			return err
		}
	}
	return nil
}

// ReadSnapshotReply reads one whole frame a responder wrote back to the
// initiator. No stream reader fronts the initiator's connection, so it
// consumes the magic itself (ConsumeSnapshotMagic) before ReadSnapshotFrame
// reads the rest.
func ReadSnapshotReply(r io.Reader) (SnapshotFrameKind, []byte, error) {
	if err := ConsumeSnapshotMagic(r); err != nil {
		return 0, nil, err
	}
	return ReadSnapshotFrame(r)
}

// ConsumeSnapshotMagic reads the 2-byte magic and refuses any value but
// SnapshotMagic, so a misordered or foreign frame is a protocol error rather
// than a length read from the wrong bytes.
func ConsumeSnapshotMagic(r io.Reader) error {
	var magicBuf [2]byte
	if _, err := io.ReadFull(r, magicBuf[:]); err != nil {
		return err
	}
	if got := binary.BigEndian.Uint16(magicBuf[:]); got != SnapshotMagic {
		return fmt.Errorf("snapshot: bad magic 0x%04x (want 0x%04x)", got, SnapshotMagic)
	}
	return nil
}

// ReadSnapshotFrame reads a G6 frame's length, kind and body after its magic.
// A zero length, which cannot hold the kind byte, and a length above
// SnapshotMaxPayload are refused before the body is allocated. The body it
// returns excludes the kind byte.
func ReadSnapshotFrame(r io.Reader) (SnapshotFrameKind, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > SnapshotMaxPayload {
		return 0, nil, fmt.Errorf("snapshot: bad length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return SnapshotFrameKind(buf[0]), buf[1:], nil
}

// PackBatch serialises records into one chunk body:
// [count:u32][len:u32][record]... with big-endian integers.
func PackBatch(records [][]byte) []byte {
	totalLen := 4
	for _, r := range records {
		totalLen += 4 + len(r)
	}
	buf := make([]byte, totalLen)
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(records)))
	off := 4
	for _, r := range records {
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(r)))
		off += 4
		copy(buf[off:], r)
		off += len(r)
	}
	return buf
}

// DecodeRecordBatch reads a batch PackBatch wrote. The declared count is
// checked before anything is allocated for it: each record takes at least its
// 4-byte length, so a count above (len(buf)-4)/4, or above maxRecords, is
// refused with ErrSnapshotBatchMalformed, and so is a buf too short to hold
// the count or a record whose length runs past buf. Bytes after the last
// record are ignored, because a reconstructed shard is zero-padded to the
// longest shard's length. Lengths are compared as uint64, so a large stated
// length cannot wrap the bound on a 32-bit build. An empty buf is an empty
// batch.
func DecodeRecordBatch(buf []byte, maxRecords uint64) ([][]byte, error) {
	if len(buf) == 0 {
		return nil, nil
	}
	if len(buf) < 4 {
		return nil, fmt.Errorf("snapshot: %d-byte batch holds no count: %w", len(buf), ErrSnapshotBatchMalformed)
	}
	count := uint64(binary.BigEndian.Uint32(buf[0:4]))
	if count > uint64(len(buf)-4)/4 || count > maxRecords {
		return nil, fmt.Errorf("snapshot: %d-byte batch declares %d records: %w", len(buf), count, ErrSnapshotBatchMalformed)
	}
	out := make([][]byte, 0, count)
	off := 4
	for i := uint64(0); i < count; i++ {
		if len(buf)-off < 4 {
			return nil, fmt.Errorf("snapshot: batch record %d holds no length: %w", i, ErrSnapshotBatchMalformed)
		}
		ln := uint64(binary.BigEndian.Uint32(buf[off : off+4]))
		off += 4
		if ln > uint64(len(buf)-off) {
			return nil, fmt.Errorf("snapshot: batch record %d of %d bytes runs past the batch: %w", i, ln, ErrSnapshotBatchMalformed)
		}
		rec := make([]byte, ln)
		copy(rec, buf[off:off+int(ln)])
		out = append(out, rec)
		off += int(ln)
	}
	return out, nil
}
