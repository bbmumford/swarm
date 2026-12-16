// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

// deliveryTransport is the Transport Wire hands the engines when
// Config.OnPeerDelivery is set: every Send goes to the wrapped transport, and
// one it refuses is reported to the hook as a lost delivery to that peer. The
// engines discard most Send errors, so the wrapper is the one place a refused
// frame is seen whichever engine sent it.
type deliveryTransport struct {
	Transport
	report func(NodeID, bool)
}

// Send passes frame to the wrapped transport and reports a refusal.
func (d deliveryTransport) Send(to NodeID, frame []byte) error {
	err := d.Transport.Send(to, frame)
	if err != nil {
		d.report(to, false)
	}
	return err
}
