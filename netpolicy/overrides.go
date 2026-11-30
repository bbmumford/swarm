// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package netpolicy

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// OverrideEvent records one change to a peer's override, for the audit hook.
type OverrideEvent struct {
	Peer string
	// By is the principal the caller authenticated before setting it.
	By      string
	Profile Profile
	Cleared bool
	At      time.Time
}

// Errors SetPeerOverride and ClearPeerOverride return.
var (
	ErrNoPeer       = errors.New("netpolicy: an override names no peer")
	ErrUnattributed = errors.New("netpolicy: an override names no principal")
	ErrOutOfBounds  = errors.New("netpolicy: an override knob lies outside the table's range")
)

// bounds is each knob's lowest and highest value over the table's profiles and
// their high-RTT widenings: the range an override must stay inside.
func (t Table) bounds() (lo, hi []int64) {
	for _, p := range t.Profiles {
		for _, q := range []Profile{p, t.widen(p)} {
			k := q.knobs()
			if lo == nil {
				lo = append([]int64(nil), k...)
				hi = append([]int64(nil), k...)
				continue
			}
			for i, v := range k {
				lo[i] = min(lo[i], v)
				hi[i] = max(hi[i], v)
			}
		}
	}
	return lo, hi
}

// OnOverride registers fn to receive every override change, the audit trail of
// who set which peer's profile.
func (e *Engine) OnOverride(fn func(OverrideEvent)) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	e.audit = append(e.audit, fn)
	e.mu.Unlock()
}

// SetPeerOverride fixes peer's profile at p until it is cleared. by names the
// principal the caller authenticated; every knob of p must be valid together
// and lie inside the range the table's own profiles span, so an override can
// pick among the table's values but never leave them.
func (e *Engine) SetPeerOverride(peer, by string, p Profile) error {
	switch {
	case peer == "":
		return ErrNoPeer
	case by == "":
		return ErrUnattributed
	}
	if err := p.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrOutOfBounds, err)
	}
	for i, v := range p.knobs() {
		if v < e.lo[i] || v > e.hi[i] {
			return ErrOutOfBounds
		}
	}
	e.writeOverride(OverrideEvent{Peer: peer, By: by, Profile: p})
	return nil
}

// ClearPeerOverride returns peer to the published profile. by names the
// principal the caller authenticated; clearing a peer with no override records
// nothing.
func (e *Engine) ClearPeerOverride(peer, by string) error {
	switch {
	case peer == "":
		return ErrNoPeer
	case by == "":
		return ErrUnattributed
	}
	m := e.overrides.Load()
	if m == nil {
		return nil
	}
	if _, ok := (*m)[peer]; !ok {
		return nil
	}
	e.writeOverride(OverrideEvent{Peer: peer, By: by, Cleared: true})
	return nil
}

// writeOverride swaps in a new override map holding ev's change and reports ev
// to the audit hooks.
func (e *Engine) writeOverride(ev OverrideEvent) {
	e.mu.Lock()
	ev.At = e.now()
	next := map[string]Profile{}
	if m := e.overrides.Load(); m != nil {
		for k, v := range *m {
			next[k] = v
		}
	}
	if ev.Cleared {
		delete(next, ev.Peer)
	} else {
		next[ev.Peer] = ev.Profile
	}
	e.overrides.Store(&next)
	audit := slices.Clone(e.audit)
	e.mu.Unlock()
	for _, fn := range audit {
		fn(ev)
	}
}

// PeerProfile is the profile in force for peer at now: its override when one
// is set, otherwise the current Snapshot's.
func (e *Engine) PeerProfile(peer string, now time.Time) Profile {
	if m := e.overrides.Load(); m != nil {
		if p, ok := (*m)[peer]; ok {
			return p
		}
	}
	return e.cur.Load().Profile(now)
}
