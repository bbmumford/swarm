// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"runtime"
	"testing"
)

// noPanic runs f and reports a panic as a test failure: these readers take
// bytes from the network and must refuse a malformed frame, never crash on it.
func noPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s panicked: %v", what, r)
		}
	}()
	f()
}

// header builds a frame prefix: magic, then a big-endian length.
func header(magic uint16, n uint32) []byte {
	b := make([]byte, 6)
	binary.BigEndian.PutUint16(b[0:2], magic)
	binary.BigEndian.PutUint32(b[2:6], n)
	return b
}

// A G1 frame is the magic, the body length and the body; its reader takes the
// length after the magic and returns it within the bound.
func TestG1FrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	body := []byte("envelope")
	if err := WriteG1Frame(&buf, body); err != nil {
		t.Fatal(err)
	}
	want := append(header(GossipMagic, uint32(len(body))), body...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("frame bytes %x, want %x", buf.Bytes(), want)
	}
	buf.Next(2)
	n, err := ReadG1Length(&buf, DefaultG1MaxPayload)
	if err != nil || n != uint32(len(body)) {
		t.Fatalf("ReadG1Length = %d, %v; want %d", n, err, len(body))
	}
}

// An empty body is a keepalive: the header alone, read back as length zero.
func TestG1KeepaliveIsTheHeaderAlone(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteG1Frame(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), header(GossipMagic, 0)) {
		t.Fatalf("keepalive bytes %x", buf.Bytes())
	}
	buf.Next(2)
	if n, err := ReadG1Length(&buf, DefaultG1MaxPayload); err != nil || n != 0 {
		t.Fatalf("ReadG1Length = %d, %v; want 0", n, err)
	}
}

// A stated length above the bound is refused with ErrG1TooLarge; one at the
// bound is accepted.
func TestG1LengthAboveTheBoundIsRefused(t *testing.T) {
	over := header(GossipMagic, 1001)[2:]
	if _, err := ReadG1Length(bytes.NewReader(over), 1000); !errors.Is(err, ErrG1TooLarge) {
		t.Fatalf("length 1001 under bound 1000: err = %v, want ErrG1TooLarge", err)
	}
	at := header(GossipMagic, 1000)[2:]
	if n, err := ReadG1Length(bytes.NewReader(at), 1000); err != nil || n != 1000 {
		t.Fatalf("length 1000 under bound 1000 = %d, %v; want accepted", n, err)
	}
}

// A G4 frame carries magic, length (flags byte included), flags and body, and
// reads back the same flags and body.
func TestReconcileFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteReconcileFrame(&buf, ReconcileFlagReply, []byte{9, 8, 7}); err != nil {
		t.Fatal(err)
	}
	want := append(header(ReconcileMagic, 4), byte(ReconcileFlagReply), 9, 8, 7)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("frame bytes %x, want %x", buf.Bytes(), want)
	}
	if err := ConsumeReconcileMagic(&buf); err != nil {
		t.Fatal(err)
	}
	flags, body, err := ReadReconcileFrame(&buf)
	if err != nil || flags != ReconcileFlagReply || !bytes.Equal(body, []byte{9, 8, 7}) {
		t.Fatalf("ReadReconcileFrame = %v, %x, %v", flags, body, err)
	}
}

// A G4 length of zero cannot hold the flags byte, and one above the bound is
// refused even when that many bytes follow; neither read panics.
func TestReconcileFrameBadLengthIsRefused(t *testing.T) {
	noPanic(t, "length 0", func() {
		if _, _, err := ReadReconcileFrame(bytes.NewReader(header(ReconcileMagic, 0)[2:])); err == nil {
			t.Error("length 0 accepted")
		}
	})
	over := append(header(ReconcileMagic, ReconcileMaxPayload+1)[2:], make([]byte, ReconcileMaxPayload+1)...)
	if _, _, err := ReadReconcileFrame(bytes.NewReader(over)); err == nil {
		t.Errorf("length %d accepted", ReconcileMaxPayload+1)
	}
	if _, _, err := ReadReconcileFrame(bytes.NewReader(append(header(ReconcileMagic, 1)[2:], 0))); err != nil {
		t.Errorf("length 1 (flags only) refused: %v", err)
	}
}

// A body that with its flags byte passes the bound is refused before any byte
// is written; one that fits exactly is written.
func TestReconcileFrameOversizeBodyIsRefusedUnwritten(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteReconcileFrame(&buf, ReconcileFlagTable, make([]byte, ReconcileMaxPayload)); err == nil {
		t.Fatal("oversize body accepted")
	}
	if buf.Len() != 0 {
		t.Fatalf("%d bytes written before the refusal", buf.Len())
	}
	if err := WriteReconcileFrame(&buf, ReconcileFlagTable, make([]byte, ReconcileMaxPayload-1)); err != nil {
		t.Fatalf("body at the bound refused: %v", err)
	}
}

// Any magic but ReconcileMagic is refused.
func TestConsumeReconcileMagicRefusesAnotherMagic(t *testing.T) {
	if err := ConsumeReconcileMagic(bytes.NewReader(header(SnapshotMagic, 0)[:2])); err == nil {
		t.Fatal("SnapshotMagic accepted as ReconcileMagic")
	}
}

// A G6 frame round-trips through ReadSnapshotReply, which consumes the magic
// itself.
func TestSnapshotFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteSnapshotFrame(&buf, SnapshotKindShardRequest, []byte{1, 2}); err != nil {
		t.Fatal(err)
	}
	want := append(header(SnapshotMagic, 3), byte(SnapshotKindShardRequest), 1, 2)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("frame bytes %x, want %x", buf.Bytes(), want)
	}
	kind, body, err := ReadSnapshotReply(&buf)
	if err != nil || kind != SnapshotKindShardRequest || !bytes.Equal(body, []byte{1, 2}) {
		t.Fatalf("ReadSnapshotReply = %v, %x, %v", kind, body, err)
	}
}

// A G6 length of zero, or above the bound with that many bytes following, is
// refused without a panic; an oversize body is refused before any byte is
// written; a whole frame under another frame's magic is refused.
func TestSnapshotFrameBoundsAndMagic(t *testing.T) {
	noPanic(t, "length 0", func() {
		if _, _, err := ReadSnapshotFrame(bytes.NewReader(header(SnapshotMagic, 0)[2:])); err == nil {
			t.Error("length 0 accepted")
		}
	})
	over := append(header(SnapshotMagic, SnapshotMaxPayload+1)[2:], make([]byte, SnapshotMaxPayload+1)...)
	if _, _, err := ReadSnapshotFrame(bytes.NewReader(over)); err == nil {
		t.Errorf("length %d accepted", SnapshotMaxPayload+1)
	}
	var buf bytes.Buffer
	if err := WriteSnapshotFrame(&buf, SnapshotKindShard, make([]byte, SnapshotMaxPayload)); err == nil || buf.Len() != 0 {
		t.Fatalf("oversize body: err %v, %d bytes written", err, buf.Len())
	}
	if err := WriteSnapshotFrame(&buf, SnapshotKindShard, make([]byte, SnapshotMaxPayload-1)); err != nil {
		t.Fatalf("body at the bound refused: %v", err)
	}
	if _, _, err := ReadSnapshotReply(bytes.NewReader(append(header(ReconcileMagic, 1), byte(SnapshotKindShard)))); err == nil {
		t.Fatal("ReconcileMagic accepted as SnapshotMagic")
	}
}

// PackBatch and DecodeRecordBatch round-trip, and bytes after the last record
// are ignored.
func TestRecordBatchRoundTrip(t *testing.T) {
	recs := [][]byte{[]byte("a"), {}, []byte("ccc")}
	got, err := DecodeRecordBatch(append(PackBatch(recs), 0, 0, 0), SnapshotBatchMaxRecords)
	if err != nil || len(got) != 3 || string(got[0]) != "a" || len(got[1]) != 0 || string(got[2]) != "ccc" {
		t.Fatalf("DecodeRecordBatch = %q, %v", got, err)
	}
	if got, err := DecodeRecordBatch(nil, SnapshotBatchMaxRecords); err != nil || got != nil {
		t.Fatalf("empty batch = %q, %v", got, err)
	}
}

// Each malformed batch is refused with ErrSnapshotBatchMalformed: no room for
// the count, a count its bytes cannot hold, a count above the bound, and a
// record running past the batch.
func TestRecordBatchMalformedIsRefused(t *testing.T) {
	count := func(n uint32, tail ...byte) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, n)
		return append(b, tail...)
	}
	cases := map[string]struct {
		buf []byte
		max uint64
	}{
		"short count":      {[]byte{0, 0, 1}, 10},
		"count over bytes": {count(2, 0, 0, 0, 0), 10},
		"count over bound": {PackBatch([][]byte{{1}, {2}}), 1},
		"record past end":  {count(1, 0, 0, 0, 9, 1, 2), 10},
	}
	for name, c := range cases {
		noPanic(t, name, func() {
			if _, err := DecodeRecordBatch(c.buf, c.max); !errors.Is(err, ErrSnapshotBatchMalformed) {
				t.Errorf("%s: err = %v, want ErrSnapshotBatchMalformed", name, err)
			}
		})
	}
	if _, err := DecodeRecordBatch(PackBatch([][]byte{{1}, {2}}), 2); err != nil {
		t.Errorf("count at the bound refused: %v", err)
	}
}

// A count its bytes cannot hold is refused before anything is sized by it: a
// claim of four million records in an eight-byte batch allocates next to
// nothing.
func TestRecordBatchCountOverBytesAllocatesNothingByIt(t *testing.T) {
	buf := make([]byte, 8)
	binary.BigEndian.PutUint32(buf, 1<<22)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := DecodeRecordBatch(buf, 1<<32)
	runtime.ReadMemStats(&after)
	if !errors.Is(err, ErrSnapshotBatchMalformed) {
		t.Fatalf("err = %v, want ErrSnapshotBatchMalformed", err)
	}
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 1<<20 {
		t.Fatalf("refusing the claim allocated %d bytes", grew)
	}
}
