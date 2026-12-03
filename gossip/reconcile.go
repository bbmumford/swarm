// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import (
	"encoding/binary"
	"fmt"
	"io"
)

// ReconcileHeaderSize is the fixed prefix of a G4 frame: the 2-byte magic and
// the 4-byte body length. The body is one flags byte, then the codec's bytes.
const ReconcileHeaderSize = 6

// ReconcileMaxPayload bounds a G4 body, flags byte included. A larger
// reconciliation runs in rateless mode, where each batch fits the bound.
const ReconcileMaxPayload uint32 = 1 << 20

// ReconcileFlags is the flags byte opening every G4 body; it names the frame
// variant.
type ReconcileFlags uint8

const (
	// ReconcileFlagTable carries the initiator's IBLT to the responder.
	ReconcileFlagTable ReconcileFlags = 0x00
	// ReconcileFlagReply carries the records the initiator is missing.
	ReconcileFlagReply ReconcileFlags = 0x01
	// ReconcileFlagRequest carries the record IDs the responder is missing;
	// the initiator answers with those records.
	ReconcileFlagRequest ReconcileFlags = 0x02
	// ReconcileFlagDecodeFailed has an empty body and tells the initiator the
	// responder's subtraction did not peel. Without it an empty reply could
	// mean either a failed decode or no difference, and the initiator's mode
	// would never leave rate 1.5 for rateless however often the table failed.
	ReconcileFlagDecodeFailed ReconcileFlags = 0x03
)

// WriteReconcileFrame writes one G4 frame: magic, length, flags, body. A body
// whose length with the flags byte passes ReconcileMaxPayload is refused
// before anything is written.
func WriteReconcileFrame(w io.Writer, flags ReconcileFlags, body []byte) error {
	if uint32(len(body)+1) > ReconcileMaxPayload {
		return fmt.Errorf("reconcile: payload too large (%d > %d)", len(body)+1, ReconcileMaxPayload)
	}
	hdr := make([]byte, ReconcileHeaderSize)
	binary.BigEndian.PutUint16(hdr[0:2], ReconcileMagic)
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(body)+1))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if _, err := w.Write([]byte{byte(flags)}); err != nil {
		return err
	}
	if len(body) > 0 {
		if _, err := w.Write(body); err != nil {
			return err
		}
	}
	return nil
}

// ReadReconcileFrame reads a G4 frame's length, flags and body after its
// magic. A zero length, which cannot hold the flags byte, and a length above
// ReconcileMaxPayload are refused before the body is allocated. The body it
// returns excludes the flags byte.
func ReadReconcileFrame(r io.Reader) (ReconcileFlags, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > ReconcileMaxPayload {
		return 0, nil, fmt.Errorf("reconcile: bad length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return ReconcileFlags(buf[0]), buf[1:], nil
}

// ConsumeReconcileMagic reads the 2-byte magic and refuses any value but
// ReconcileMagic. A responder's stream reader consumes the magic to pick the
// handler; the initiator, which no such reader fronts, reads each reply's
// magic with this, so a misordered frame is a protocol error rather than a
// length read from the wrong bytes.
func ConsumeReconcileMagic(r io.Reader) error {
	var magicBuf [2]byte
	if _, err := io.ReadFull(r, magicBuf[:]); err != nil {
		return err
	}
	if got := binary.BigEndian.Uint16(magicBuf[:]); got != ReconcileMagic {
		return fmt.Errorf("reconcile: bad magic 0x%04x (want 0x%04x)", got, ReconcileMagic)
	}
	return nil
}
