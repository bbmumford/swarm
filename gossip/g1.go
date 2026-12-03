// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package gossip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// G1HeaderSize is the fixed size of a G1 frame header: the 2-byte magic and
// the 4-byte big-endian body length.
const G1HeaderSize = 6

// DefaultG1MaxPayload is the body bound a G1 reader applies when its driver
// sets none. It catches a corrupted length header (a proxy's broken frame
// reassembly reads as a huge length) while still admitting a full-state
// exchange on a fleet of reasonable size.
const DefaultG1MaxPayload uint32 = 1 << 20 // 1 MiB

// ErrG1TooLarge is the refusal of a G1 frame whose stated body length passes
// the reader's bound. ReadG1Length returns it before anything is allocated
// for the body, and the driver ends the stream, since the bytes that follow
// cannot be framed.
var ErrG1TooLarge = errors.New("gossip: G1 body length passes the bound")

// WriteG1Frame writes body as one G1 frame: the magic and the body length,
// then the body. The header and the body are separate writes, as the stream
// adapters the driver runs over frame each write on its own. An empty body
// is a keepalive, which the reader answers with nothing.
func WriteG1Frame(w io.Writer, body []byte) error {
	hdr := make([]byte, G1HeaderSize)
	binary.BigEndian.PutUint16(hdr[0:2], GossipMagic)
	binary.BigEndian.PutUint32(hdr[2:6], uint32(len(body)))
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if len(body) == 0 {
		return nil
	}
	_, err := w.Write(body)
	return err
}

// ReadG1Length reads a G1 frame's body length after its magic, which the
// stream's reader has already consumed to pick this frame's handler. A zero
// length is a keepalive. A length above max is refused with ErrG1TooLarge.
func ReadG1Length(r io.Reader, max uint32) (uint32, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n > max {
		return 0, fmt.Errorf("gossip: G1 body of %d bytes, bound %d: %w", n, max, ErrG1TooLarge)
	}
	return n, nil
}
