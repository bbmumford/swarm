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
	// MissedKeepalives is how many probes in a row a peer may leave
	// unanswered before the Node demotes it from the eager tree.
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
