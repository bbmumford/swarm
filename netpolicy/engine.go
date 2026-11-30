// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package netpolicy

import (
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Signals is one reading of the node's own network state. A value the
// platform cannot measure stays unknown: a zero RTT, a negative Loss, a Battery
// of zero or below. The Engine reads a malformed value (NaN, a loss above 1, a
// negative RTT, a link code past cellular) as unknown too.
type Signals struct {
	Link Link
	// RTT is the node's smoothed round trip.
	RTT time.Duration
	// Loss is the recent miss rate in [0, 1].
	Loss float64
	// Battery is the charge level in (0, 1]; Draining is set while the node
	// runs on it.
	Battery  float64
	Draining bool
	// At is when the reading was taken; zero means now.
	At time.Time
}

// absent is the reading Update resolves a stale one as.
var absent = Signals{Link: LinkUnknown, Loss: -1, Battery: -1}

// sanitize turns every malformed value into its unknown form, so one bad
// number cannot steer the resolution.
func sanitize(s Signals) Signals {
	if s.Link > LinkCellular {
		s.Link = LinkUnknown
	}
	if s.RTT < 0 {
		s.RTT = 0
	}
	if math.IsNaN(s.Loss) || s.Loss < 0 || s.Loss > 1 {
		s.Loss = -1
	}
	if math.IsNaN(s.Battery) || s.Battery <= 0 || s.Battery > 1 {
		s.Battery = -1
	}
	return s
}

// Reason says which rule produced a Snapshot.
type Reason uint8

// The reasons a Snapshot is published.
const (
	// ReasonStart is the table's fallback profile, before any reading.
	ReasonStart Reason = iota
	// ReasonLink is the reading's link.
	ReasonLink
	// ReasonPredictive is a tightening a rising RTT with loss on a draining
	// battery chose.
	ReasonPredictive
	// ReasonRescue is the cellular profile a low, draining battery took.
	ReasonRescue
	// ReasonStale is the resolution of a reading older than MaxSignalAge,
	// taken as no reading at all.
	ReasonStale
	// ReasonRTT is a change of the high-RTT widening alone, on the same link.
	ReasonRTT
)

// Snapshot is one published resolution. It is immutable: the Engine replaces
// it whole and never edits one it has published.
type Snapshot struct {
	// Generation counts publications from 1, so a reader can keep the newest
	// of two snapshots.
	Generation uint64
	// Link is the link whose profile applies.
	Link   Link
	Reason Reason
	// At is when the Engine published it.
	At time.Time

	from, to Profile
	rampEnd  time.Time
}

// Profile is the profile in force at now: the resolved profile, with
// ReconcilePacing and SnapshotChunkMax on their line from the values in force
// before while now is inside the ramp. A now before At, which a clock stepped
// back gives, reads the resolved profile.
func (s *Snapshot) Profile(now time.Time) Profile {
	p := s.to
	if !now.Before(s.rampEnd) || now.Before(s.At) {
		return p
	}
	f := float64(now.Sub(s.At)) / float64(s.rampEnd.Sub(s.At))
	p.ReconcilePacing = rampInt(s.from.ReconcilePacing, s.to.ReconcilePacing, f)
	p.SnapshotChunkMax = rampInt(s.from.SnapshotChunkMax, s.to.SnapshotChunkMax, f)
	return p
}

// rampInt is the point f of the way from a to b. Zero is unpaced, which has no
// finite point to move from or to, so a change into or out of it reads b at
// once.
func rampInt(a, b int, f float64) int {
	if a == 0 || b == 0 {
		return b
	}
	return a + int(f*float64(b-a))
}

// Engine resolves a Table against readings. It is safe for concurrent use:
// readers load the current Snapshot without a lock; Update and the override
// writers serialise on one mutex.
type Engine struct {
	table  Table
	now    func() time.Time
	lo, hi []int64

	cur       atomic.Pointer[Snapshot]
	overrides atomic.Pointer[map[string]Profile]

	mu           sync.Mutex
	baseline     time.Duration
	pending      Link
	pendingSince time.Time
	pendingSet   bool
	last         time.Time
	subs         []func(*Snapshot)
	audit        []func(OverrideEvent)
}

// New validates t and starts an Engine on its fallback profile. now is the
// clock every resolution reads; nil is time.Now.
func New(t Table, now func() time.Time) (*Engine, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	profiles := make(map[Link]Profile, len(t.Profiles))
	for l, p := range t.Profiles {
		profiles[l] = p
	}
	t.Profiles = profiles
	e := &Engine{table: t, now: now}
	e.lo, e.hi = t.bounds()
	at := now()
	p := t.profileFor(t.Fallback)
	e.cur.Store(&Snapshot{Generation: 1, Link: t.Fallback, Reason: ReasonStart, At: at, from: p, to: p, rampEnd: at})
	e.last = at
	return e, nil
}

// Current is the Snapshot in force.
func (e *Engine) Current() *Snapshot { return e.cur.Load() }

// Subscribe registers fn to receive every Snapshot Update publishes. It runs
// on the updating goroutine after the Engine's lock is released; under
// concurrent Updates two snapshots can arrive out of order, and the higher
// Generation is the newer.
func (e *Engine) Subscribe(fn func(*Snapshot)) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	e.subs = append(e.subs, fn)
	e.mu.Unlock()
}

// Update folds one reading into the table and publishes a new Snapshot when
// the resolved link or profile changes; it returns the Snapshot in force
// afterwards. The rules, in order: a reading older than MaxSignalAge counts as
// absent; a low, draining battery takes the cellular profile at once; a
// rising RTT with loss on a draining battery tightens the target by
// PredictiveSteps; a target tighter than the current link applies once it has
// persisted for ConfirmWindow, and any other applies at once; an RTT above
// HighRTT widens the result. A clock that reads earlier than the previous
// Update restarts the confirm window from now.
func (e *Engine) Update(s Signals) *Snapshot {
	now := e.now()
	s = sanitize(s)
	t := e.table

	e.mu.Lock()
	reason := ReasonLink
	if s.At.IsZero() {
		s.At = now
	}
	if t.MaxSignalAge > 0 && now.Sub(s.At) > t.MaxSignalAge {
		s, reason = absent, ReasonStale
	}
	if now.Before(e.last) {
		e.pendingSet = false
	}
	e.last = now

	target := s.Link
	rescue := t.RescueLevel > 0 && s.Battery > 0 && s.Battery < t.RescueLevel && s.Draining
	switch {
	case rescue:
		target, reason = LinkCellular, ReasonRescue
	case e.predictive(s):
		target, reason = linkAtRank(target.rank()+t.PredictiveSteps), ReasonPredictive
	}
	e.observeBaseline(s.RTT)

	cur := e.cur.Load()
	next := cur.Link
	switch {
	case rescue:
		next, e.pendingSet = target, false
	case target.rank() > cur.Link.rank():
		if !e.pendingSet || e.pending != target {
			e.pending, e.pendingSince, e.pendingSet = target, now, true
		}
		if now.Sub(e.pendingSince) >= t.ConfirmWindow {
			next, e.pendingSet = target, false
		}
	default:
		next, e.pendingSet = target, false
	}

	p := t.profileFor(next)
	if t.HighRTT > 0 && s.RTT > t.HighRTT {
		p = t.widen(p)
	}
	if next == cur.Link && p == cur.to {
		e.mu.Unlock()
		return cur
	}
	if next == cur.Link {
		reason = ReasonRTT
	}
	sn := &Snapshot{
		Generation: cur.Generation + 1,
		Link:       next,
		Reason:     reason,
		At:         now,
		from:       cur.Profile(now),
		to:         p,
		rampEnd:    now.Add(t.Ramp),
	}
	e.cur.Store(sn)
	subs := slices.Clone(e.subs)
	e.mu.Unlock()
	for _, fn := range subs {
		fn(sn)
	}
	return sn
}

// predictive reports whether s shows the RTT risen above the slow baseline by
// the table's factor, with loss at its threshold, on a draining battery. A
// reading with no RTT, no loss value or no baseline yet never fires it.
func (e *Engine) predictive(s Signals) bool {
	t := e.table
	return t.PredictiveSteps > 0 && e.baseline > 0 && s.RTT > 0 && s.Loss >= 0 &&
		float64(s.RTT) > float64(e.baseline)*t.RTTRiseFactor &&
		s.Loss >= t.LossThreshold && s.Draining
}

// observeBaseline moves the slow RTT baseline the predictive rule compares
// against; the first RTT seeds it.
func (e *Engine) observeBaseline(rtt time.Duration) {
	if rtt <= 0 || e.table.PredictiveSteps == 0 {
		return
	}
	if e.baseline == 0 {
		e.baseline = rtt
		return
	}
	e.baseline += time.Duration(e.table.BaselineGain * float64(rtt-e.baseline))
}
