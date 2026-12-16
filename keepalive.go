// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"time"

	"github.com/bbmumford/swarm/netpolicy"
	pb "github.com/bbmumford/swarm/proto/pb"
)

// srttGain is the divisor of the step a round-trip sample moves the smoothed
// RTT by: an eighth of the difference, so one slow answer cannot carry a peer
// past its profile's RTT ceiling on its own.
const srttGain = 8

// keepaliveTargets lists the peers keepaliveTick probes: every tree edge, and
// every demoted peer, whose answer is its only way back into the eager tree.
func (pt *peerTable) keepaliveTargets() []NodeID {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	out := make([]NodeID, 0)
	for id, p := range pt.ctxBy {
		p.mu.RLock()
		if p.isTreeEdge || p.demoted {
			out = append(out, id)
		}
		p.mu.RUnlock()
	}
	return out
}

// probe decides id's keepalive at now. While the last probe is younger than
// interval it returns 0. Otherwise it counts a last probe still unanswered as
// a miss (missed reports that this call counted one), demotes the peer once
// its misses in a row reach limit, whether or not it has ever answered
// (demoted reports that this call did), and returns the nonce of a new probe.
// A now before the last probe, which a clock stepped back gives, restarts the
// interval from now and counts nothing.
func (pt *peerTable) probe(id NodeID, now time.Time, interval time.Duration, limit int) (nonce uint64, missed, demoted bool) {
	pt.mu.RLock()
	p, ok := pt.ctxBy[id]
	pt.mu.RUnlock()
	if !ok {
		return 0, false, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if now.Before(p.pingSent) {
		p.pingSent = now
		return 0, false, false
	}
	if !p.pingSent.IsZero() && now.Sub(p.pingSent) < interval {
		return 0, false, false
	}
	if p.pingNonce != 0 {
		p.missed++
		missed = true
		if !p.demoted && p.missed >= limit {
			p.demoted, p.isTreeEdge, demoted = true, false, true
		}
	}
	nonce = pt.nonces.Add(1)
	p.pingNonce, p.pingSent = nonce, now
	return nonce, missed, demoted
}

// answered takes id's answer carrying nonce at now. A nonce that is not the
// probe awaiting an answer changes nothing and returns ok false. The awaited
// answer clears the misses, smooths its round trip into the RTT, and returns
// a demoted peer to the candidates (restored reports that it did).
func (pt *peerTable) answered(id NodeID, nonce uint64, now time.Time) (ok, restored bool, srtt time.Duration) {
	pt.mu.RLock()
	p, found := pt.ctxBy[id]
	pt.mu.RUnlock()
	if !found {
		return false, false, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if nonce == 0 || nonce != p.pingNonce {
		return false, false, p.srtt
	}
	if rtt := now.Sub(p.pingSent); rtt > 0 {
		if p.srtt == 0 {
			p.srtt = rtt
		} else {
			p.srtt += (rtt - p.srtt) / srttGain
		}
	}
	restored = p.demoted
	p.pingNonce, p.missed, p.demoted = 0, 0, false
	return true, restored, p.srtt
}

// liveness reports id's smoothed RTT and whether it is demoted; an unknown
// peer reads zero and false.
func (pt *peerTable) liveness(id NodeID) (srtt time.Duration, demoted bool) {
	pt.mu.RLock()
	p, ok := pt.ctxBy[id]
	pt.mu.RUnlock()
	if !ok {
		return 0, false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.srtt, p.demoted
}

// SetLiveness installs the policy keepaliveTick and overCeiling read each
// peer's profile from, and the hook told of each demotion (true) and each
// return (false) with the peer's smoothed RTT. Wire calls it.
func (e *plumtreesEngine) SetLiveness(policy *netpolicy.Engine, hook func(NodeID, bool, time.Duration)) {
	e.policy, e.onLiveness = policy, hook
}

// SetDelivery installs the hook told of each keepalive answered (true) and each
// probe found unanswered (false). Wire calls it with Config.OnPeerDelivery.
func (e *plumtreesEngine) SetDelivery(hook func(NodeID, bool)) {
	e.onDelivery = hook
}

// keepaliveTick probes each keepalive target whose profile interval has passed
// since its last probe, demoting those its missed-keepalive limit finds
// silent. Tick calls it; with no policy installed it does nothing.
func (e *plumtreesEngine) keepaliveTick(now time.Time) {
	if e.policy == nil {
		return
	}
	for _, id := range e.peers.keepaliveTargets() {
		prof := e.policy.PeerProfile(string(id), now)
		nonce, missed, demoted := e.peers.probe(id, now, prof.KeepaliveInterval, prof.MissedKeepalives)
		if missed && e.onDelivery != nil {
			e.onDelivery(id, false)
		}
		if demoted && e.onLiveness != nil {
			srtt, _ := e.peers.liveness(id)
			e.onLiveness(id, true, srtt)
		}
		if nonce == 0 {
			continue
		}
		if frame, err := encodeFrame(frameKeepalive(nonce, false)); err == nil {
			_ = e.tport.Send(id, frame)
		}
	}
}

// handleKeepalive answers a probe with its own nonce and records an answer to
// one of this node's probes. A Keepalive whose nonce is 0 asks for nothing and
// is dropped.
func (e *plumtreesEngine) handleKeepalive(from NodeID, k *pb.Keepalive) error {
	nonce := k.GetNonce()
	if nonce == 0 {
		return nil
	}
	if !k.GetReply() {
		frame, err := encodeFrame(frameKeepalive(nonce, true))
		if err != nil {
			return err
		}
		return e.tport.Send(from, frame)
	}
	ok, restored, srtt := e.peers.answered(from, nonce, e.nowFn())
	if ok && e.onDelivery != nil {
		e.onDelivery(from, true)
	}
	if ok && restored && e.onLiveness != nil {
		e.onLiveness(from, false, srtt)
	}
	return nil
}

// overCeiling marks each of ids whose smoothed RTT is above its profile's RTT
// ceiling; bestTreeEdges seeds those after the rest. A peer with no answered
// probe has no RTT and is never marked.
func (e *plumtreesEngine) overCeiling(ids []NodeID) map[NodeID]bool {
	out := make(map[NodeID]bool, len(ids))
	if e.policy == nil {
		return out
	}
	now := e.nowFn()
	for _, id := range ids {
		srtt, _ := e.peers.liveness(id)
		if c := e.policy.PeerProfile(string(id), now).RTTCeiling; c > 0 && srtt > c {
			out[id] = true
		}
	}
	return out
}
