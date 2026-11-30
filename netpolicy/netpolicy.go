// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

// Package netpolicy resolves the network profile a mesh node paces itself
// by. A Table, supplied per mesh as data, holds one Profile for each Link and
// the rules that move between them; an Engine folds the node's own link, RTT,
// loss and battery readings into that table and publishes the result as an
// immutable, generation-stamped Snapshot. A reader takes one Snapshot and
// reads every knob from it, so it never sees part of one resolution and part
// of the next. The swarm Node reads each peer's keepalive interval,
// missed-keepalive limit and RTT ceiling through PeerProfile; the gossip,
// retry, pacing, snapshot and hypercube knobs are for the mesh that runs over
// the Node. Nothing a remote peer says reaches the Engine: its inputs are the
// local readings and the overrides the Engine's holder sets.
package netpolicy

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Link is the kind of network path the node is on.
type Link uint8

// The link codes every table is keyed by.
const (
	LinkUnknown Link = iota
	LinkEthernet
	LinkWiFi
	LinkVPN
	LinkCellular
)

// String names the link for logs and test failures.
func (l Link) String() string {
	switch l {
	case LinkEthernet:
		return "ethernet"
	case LinkWiFi:
		return "wifi"
	case LinkVPN:
		return "vpn"
	case LinkCellular:
		return "cellular"
	default:
		return "unknown"
	}
}

// rank orders links from least to most constrained. Update applies a move to
// a higher rank only after the table's confirm window and a move to an equal
// or lower rank at once. An unknown link ranks with WiFi, neither assumed fast
// nor assumed metered.
func (l Link) rank() int {
	switch l {
	case LinkEthernet:
		return 0
	case LinkVPN:
		return 2
	case LinkCellular:
		return 3
	default:
		return 1
	}
}

// linkAtRank is the link on rung r of the ladder rank defines; a rung past the
// top is cellular.
func linkAtRank(r int) Link {
	switch {
	case r <= 0:
		return LinkEthernet
	case r == 1:
		return LinkWiFi
	case r == 2:
		return LinkVPN
	default:
		return LinkCellular
	}
}

// Profile is one resolution of every pacing knob. Durations are intervals and
// sizes are bytes; a zero ReconcilePacing means unpaced and a zero
// HypercubeMaxDims means unbounded.
type Profile struct {
	GossipMin          time.Duration
	GossipBase         time.Duration
	GossipMax          time.Duration
	FreshnessProbeMin  time.Duration
	FreshnessProbeMax  time.Duration
	RumorRetryInitial  time.Duration
	RumorRetryMax      time.Duration
	RumorFanout        int
	ReconcilePacing    int
	SnapshotChunkMax   int
	SnapshotShardCount int
	HypercubeMaxDims   int

	// KeepaliveInterval is how often the swarm Node probes a tree edge.
	KeepaliveInterval time.Duration
	// MissedKeepalives is how many probes in a row a peer that has answered
	// before may leave unanswered before the Node demotes it from the eager
	// tree.
	MissedKeepalives int
	// RTTCeiling is the smoothed round trip above which the Node seeds a peer
	// into the eager tree only after every peer within it; zero places none
	// after the rest.
	RTTCeiling time.Duration
}

// knobs lists the profile's values as integers in one fixed order, so the
// override bounds check covers every knob, including one added later.
func (p Profile) knobs() []int64 {
	return []int64{
		int64(p.GossipMin), int64(p.GossipBase), int64(p.GossipMax),
		int64(p.FreshnessProbeMin), int64(p.FreshnessProbeMax),
		int64(p.RumorRetryInitial), int64(p.RumorRetryMax),
		int64(p.RumorFanout), int64(p.ReconcilePacing), int64(p.SnapshotChunkMax),
		int64(p.SnapshotShardCount), int64(p.HypercubeMaxDims),
		int64(p.KeepaliveInterval), int64(p.MissedKeepalives), int64(p.RTTCeiling),
	}
}

// validate refuses a profile whose knobs cannot all be honoured together.
func (p Profile) validate() error {
	switch {
	case p.GossipMin <= 0 || p.GossipBase < p.GossipMin || p.GossipMax < p.GossipBase:
		return errors.New("gossip intervals must satisfy 0 < min <= base <= max")
	case p.FreshnessProbeMin <= 0 || p.FreshnessProbeMax < p.FreshnessProbeMin:
		return errors.New("freshness probe intervals must satisfy 0 < min <= max")
	case p.RumorRetryInitial <= 0 || p.RumorRetryMax < p.RumorRetryInitial:
		return errors.New("rumor retries must satisfy 0 < initial <= max")
	case p.RumorFanout < 1 || p.SnapshotShardCount < 1 || p.SnapshotChunkMax <= 0:
		return errors.New("fan-out, shard count and snapshot chunk must be positive")
	case p.ReconcilePacing < 0 || p.HypercubeMaxDims < 0:
		return errors.New("pacing and hypercube bound must not be negative")
	case p.KeepaliveInterval <= 0 || p.MissedKeepalives < 1 || p.RTTCeiling < 0:
		return errors.New("keepalive interval and missed limit must be positive and the RTT ceiling not negative")
	}
	return nil
}

// Table is one mesh's policy as data: its profiles and the rules that choose
// between them. New validates it once; the Engine never changes it.
type Table struct {
	// Profiles holds a profile per link; a link with no entry takes
	// Fallback's.
	Profiles map[Link]Profile
	Fallback Link

	// ConfirmWindow is how long a tighter target must persist before it
	// applies; a looser one applies at once.
	ConfirmWindow time.Duration

	// PredictiveSteps is how many rungs tighter the target moves when the RTT
	// has risen above RTTRiseFactor times its slow baseline, loss is at or
	// above LossThreshold and the battery is draining; zero turns the rule
	// off. BaselineGain is the weight a new RTT reading carries in that
	// baseline.
	PredictiveSteps int
	RTTRiseFactor   float64
	LossThreshold   float64
	BaselineGain    float64

	// RescueLevel is the battery level below which a draining battery takes
	// the cellular profile at once, without the confirm window; zero turns
	// it off.
	RescueLevel float64

	// HighRTT is the RTT above which GossipMin and RumorRetryInitial are
	// raised to at least HighRTTGossipMin and HighRTTRetryInitial; zero turns
	// it off.
	HighRTT             time.Duration
	HighRTTGossipMin    time.Duration
	HighRTTRetryInitial time.Duration

	// Ramp is how long ReconcilePacing and SnapshotChunkMax take to move in a
	// straight line to a new profile's values; every other knob changes at
	// once.
	Ramp time.Duration

	// MaxSignalAge is the oldest a reading may be and still count; an older
	// one resolves as though no reading had come. Zero accepts any age.
	MaxSignalAge time.Duration
}

// ErrInvalidTable is returned by New for a table it cannot resolve from.
var ErrInvalidTable = errors.New("netpolicy: invalid table")

func (t Table) validate() error {
	if len(t.Profiles) == 0 {
		return fmt.Errorf("%w: no profiles", ErrInvalidTable)
	}
	if _, ok := t.Profiles[t.Fallback]; !ok {
		return fmt.Errorf("%w: no profile for the fallback link %s", ErrInvalidTable, t.Fallback)
	}
	for l, p := range t.Profiles {
		if l > LinkCellular {
			return fmt.Errorf("%w: link code %d is not a Link", ErrInvalidTable, l)
		}
		if err := p.validate(); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrInvalidTable, l, err)
		}
	}
	switch {
	case t.ConfirmWindow < 0 || t.Ramp < 0 || t.MaxSignalAge < 0:
		return fmt.Errorf("%w: confirm window, ramp and signal age must not be negative", ErrInvalidTable)
	case t.PredictiveSteps < 0:
		return fmt.Errorf("%w: predictive steps must not be negative", ErrInvalidTable)
	case t.PredictiveSteps > 0 && (!(t.RTTRiseFactor >= 1) || !(t.LossThreshold >= 0 && t.LossThreshold <= 1) || !(t.BaselineGain > 0 && t.BaselineGain <= 1)):
		return fmt.Errorf("%w: the predictive rule needs a rise factor of at least 1, a loss threshold in [0, 1] and a baseline gain in (0, 1]", ErrInvalidTable)
	case !(t.RescueLevel >= 0 && t.RescueLevel < 1):
		return fmt.Errorf("%w: the rescue level must lie in [0, 1)", ErrInvalidTable)
	case t.HighRTT < 0 || (t.HighRTT > 0 && (t.HighRTTGossipMin <= 0 || t.HighRTTRetryInitial <= 0)):
		return fmt.Errorf("%w: a high-RTT rule needs a positive gossip floor and retry floor", ErrInvalidTable)
	}
	return nil
}

// profileFor is l's profile, or Fallback's when l has none.
func (t Table) profileFor(l Link) Profile {
	if p, ok := t.Profiles[l]; ok {
		return p
	}
	return t.Profiles[t.Fallback]
}

// widen raises GossipMin and RumorRetryInitial to the high-RTT floors, and the
// bounds above them as far as they need, so the result still validates.
func (t Table) widen(p Profile) Profile {
	if p.GossipMin < t.HighRTTGossipMin {
		p.GossipMin = t.HighRTTGossipMin
	}
	if p.GossipBase < p.GossipMin {
		p.GossipBase = p.GossipMin
	}
	if p.GossipMax < p.GossipBase {
		p.GossipMax = p.GossipBase
	}
	if p.RumorRetryInitial < t.HighRTTRetryInitial {
		p.RumorRetryInitial = t.HighRTTRetryInitial
	}
	if p.RumorRetryMax < p.RumorRetryInitial {
		p.RumorRetryMax = p.RumorRetryInitial
	}
	return p
}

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
