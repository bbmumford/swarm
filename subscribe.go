// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"sync"
)

func (n *nodeImpl) Subscribe(topic Topic, sub Subscriber) (Unsubscribe, error) {
	if sub == nil {
		return nil, ErrInvalidConfig
	}
	id := n.subSeq.Add(1)

	// Gap-free replay: the subscriber is registered BEFORE the snapshot is
	// taken (so no record can slip between snapshot and registration), but
	// live deliveries are queued behind a gate until replay completes, then
	// flushed with per-slot HLC dedup. The subscriber therefore sees every
	// record exactly once, replay-then-live, with no interleaving.
	gate := &subGate{inner: sub, replaying: true}
	n.subsMu.Lock()
	if n.subs[topic] == nil {
		n.subs[topic] = make(map[uint64]Subscriber)
	}
	n.subs[topic][id] = gate.deliver
	n.subsMu.Unlock()

	// Replay the current state — including tombstones: a late subscriber
	// must learn about deaths, not just survivors.
	// Keyed by SLOT, not by node: under composite keys one node holds many
	// records on a topic, so a node-keyed map would keep only the last
	// replayed HLC and then suppress live deliveries for that node's OTHER
	// keys whose HLC happened to be lower — a silent, permanent delivery
	// loss. The dedup comment below always said "same slot"; with composite
	// keys the slot is (NodeID, Key).
	replayed := make(map[recordKey]uint64)
	for _, r := range n.store.topicRecordsAll(topic) {
		replayed[keyOf(r)] = r.HLC
		_ = sub(cloneRecord(r))
	}
	gate.finishReplay(replayed)

	return func() {
		n.subsMu.Lock()
		defer n.subsMu.Unlock()
		if subs := n.subs[topic]; subs != nil {
			delete(subs, id)
		}
	}, nil
}

// subGate serialises a subscriber's replay-then-live transition.
type subGate struct {
	mu        sync.Mutex
	inner     Subscriber
	replaying bool
	queue     []Record
}

func (g *subGate) deliver(r Record) error {
	g.mu.Lock()
	if g.replaying {
		g.queue = append(g.queue, r)
		g.mu.Unlock()
		return nil
	}
	g.mu.Unlock()
	return g.inner(r)
}

// finishReplay flushes live records queued during replay, skipping any
// already covered by the replayed snapshot (same slot, HLC not newer).
//
// 🛑 `replaying` stays TRUE until the queue is fully drained, and is cleared
// only while holding the lock with the queue empty. Clearing it before the
// flush — which is what this did — opens the transition in two ways at once:
// a concurrent deliver() reads replaying==false and calls g.inner directly,
// so (a) the subscriber is entered by several goroutines simultaneously,
// breaking the serialisation this type exists to provide, and (b) that live
// record can overtake records queued BEFORE it, so replay/live ordering is
// not monotonic. Measured before the fix: 6 concurrent entries, and a queued
// record delivered after three live ones.
//
// ⚠ `-race` is CLEAN on that defect and always was — the queue handoff is
// properly locked, so nothing races in this package's memory. What breaks is
// the contract the gate advertises, and the damage lands in the subscriber's
// state where the detector cannot see it.
//
// The drain loop re-checks under the lock because deliver() may enqueue more
// while the previous batch is being handed to the subscriber. A subscriber is
// never entered concurrently because only this goroutine calls g.inner while
// replaying is still set.
//
// ⚠ TERMINATION IS A RATE COMPARISON, AND IT IS THE PRICE OF THE GUARANTEE
// (measured by @Z-345, recorded here so nobody re-derives it): the loop exits
// when it finds the queue empty under the lock, so Subscribe returns only once
// the subscriber has caught up with arrivals. **A 2ms subscriber against a
// topic published for 3s returned after 5,695ms instead of 123ms — 46×.**
//
// This is NOT a defect to be bounded away: you cannot both hold the gate shut
// until the queue drains AND return early — an early return is precisely the
// pre-fix bug (live records overtaking queued ones, subscriber entered
// concurrently). The termination condition is already carried by
// `Subscriber`'s documented MUST-NOT-BLOCK contract, which @Z's probe
// deliberately violates to force the case. Every in-tree subscriber is an
// in-memory index update and outruns any publisher by orders of magnitude.
//
// 🛑 So the correct response to a slow Subscribe is to fix the SUBSCRIBER, not
// to weaken this loop. If a future subscriber genuinely must do slow work, it
// owes a hand-off to its own goroutine — which the Subscriber contract already
// requires of it.
func (g *subGate) finishReplay(replayed map[recordKey]uint64) {
	g.mu.Lock()
	for len(g.queue) > 0 {
		batch := g.queue
		g.queue = nil
		g.mu.Unlock()
		for _, r := range batch {
			if hlc, ok := replayed[keyOf(r)]; ok && r.HLC <= hlc {
				continue
			}
			_ = g.inner(r)
		}
		g.mu.Lock()
	}
	g.replaying = false
	g.mu.Unlock()
}

// recordAccepted fans one accepted store change out to the OnAccepted
// stream and topic subscribers. The record is cloned ONCE here so neither
// the hook nor any subscriber shares byte slices with the store — a
// mutating consumer can corrupt its own view, never the CRDT.
func (n *nodeImpl) recordAccepted(r Record) {
	r = cloneRecord(r)
	if n.cfg.OnAccepted != nil {
		n.cfg.OnAccepted(r)
	}
	n.deliverToSubs(r)
}

// dispatchToSubscribers is invoked from ReceiveFrame after each successful
// Apply. The Plumtrees handler performs the apply; subscribers observe new
// records via the records-arrived-since-last-snapshot pattern exposed by
// InternalStore for tests + the convergence simulator.
func (n *nodeImpl) dispatchToSubscribers(from NodeID) {
	_ = from
}

// deliverToSubs delivers a record to all subscribers of its topic.
// Called from Node.Publish for local records, from plumtrees and merkle
// after applying remote records.
// 🛑 THE SNAPSHOT IS A SLICE, NOT THE MAP. `subs := n.subs[r.Topic]` copies a
// map HEADER — a pointer — so releasing the lock and then ranging over it
// iterates live shared state. Subscribe writes `n.subs[topic][id]` and the
// unsubscribe closure deletes from that same inner map; both hold subsMu,
// but this read did not, so a subscribe or unsubscribe concurrent with a
// delivery is a concurrent map read/write. Go may panic outright
// ("concurrent map iteration and map write") rather than merely tearing.
//
// MEASURED: the race detector fires on Subscribe (node.go:264) against this
// range. Copying the CALLBACKS under the lock closes it while still keeping
// subscriber code out of the critical section — which is why the lock was
// being released here in the first place.
func (n *nodeImpl) deliverToSubs(r Record) {
	n.subsMu.RLock()
	subs := n.subs[r.Topic]
	fns := make([]Subscriber, 0, len(subs))
	for _, fn := range subs {
		fns = append(fns, fn)
	}
	n.subsMu.RUnlock()
	for _, fn := range fns {
		_ = fn(r)
	}
}
