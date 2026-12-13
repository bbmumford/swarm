// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"time"
)

func (n *nodeImpl) Publish(topic Topic, body []byte) error {
	return n.PublishKeyed(topic, "", body)
}

func (n *nodeImpl) PublishKeyed(topic Topic, key string, body []byte) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	if !n.engines.Load() {
		return ErrNotWired
	}
	// A paused node still publishes: eager-push records to existing tree
	// edges go out on correctness paths during pause, and Publish from the
	// local node is treated as correctness-critical.
	if len(body) > n.cfg.MaxRecordBytes {
		return ErrTooLarge
	}
	// Enforced locally as well as at the inbound gate: MaxKeyBytes is an
	// encoding invariant (the u16 length prefix in signableBytes), so a
	// record that violates it must never be signed in the first place.
	if len(key) > MaxKeyBytes {
		return ErrTooLarge
	}

	r := Record{
		Topic:  topic,
		NodeID: n.id,
		Key:    key,
		HLC:    n.hlc.Now(),
		// Deep-copy: the store, the wire encoder, and every subscriber
		// share this slice from here on — a caller mutating its body
		// buffer after Publish must not corrupt any of them.
		Body: append([]byte(nil), body...),
	}
	signRecord(&r, n.priv)
	n.plum.Publish(r)

	// Notify local subscribers + the accepted-change stream.
	n.recordAccepted(r)
	return nil
}

func (n *nodeImpl) PublishTombstone(topic Topic) error {
	return n.PublishKeyedTombstone(topic, "")
}

func (n *nodeImpl) PublishKeyedTombstone(topic Topic, key string) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	if !n.engines.Load() {
		return ErrNotWired
	}
	if len(key) > MaxKeyBytes {
		return ErrTooLarge
	}
	r := Record{
		Topic:     topic,
		NodeID:    n.id,
		Key:       key,
		HLC:       n.hlc.Now(),
		Tombstone: true,
	}
	signRecord(&r, n.priv)
	n.plum.Publish(r)
	n.recordAccepted(r)
	return nil
}

// PublishObserverTombstone implements swarm.Node. It signs an
// attestation that (topic, target) is dead with THIS node's private
// key, marks ObserverNodeID = n.id, and broadcasts. The CRDT on every
// consumer accumulates these attestations and only synthesises an
// effective tombstone after K-of-N distinct ObserverNodeIDs report
// within the corroboration window — see recordStore.applyAttestationLocked.
//
// Callers should restrict invocation to peers with the anchor role and
// see that the LAD directory drops the target as well, so it converges
// in lock-step. loom node has two. ConnectionManager.emitPeerTombstone,
// which the zombie-session sweep calls once shouldEmitObserverTombstone
// has checked the role, pairs this call with the directory's EvictPeer.
// The callback InitSwarm registers on the directory's liveness sweep
// (SetOnLivenessEvict) checks SelfRole itself and runs for a node that
// sweep has already dropped.
func (n *nodeImpl) PublishObserverTombstone(topic Topic, target NodeID) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	if !n.engines.Load() {
		return ErrNotWired
	}
	if target == "" || target == n.id {
		// Refuse to attest against self — that is the owner-tombstone
		// path (PublishTombstone). Refuse empty target — meaningless.
		return nil
	}
	now := time.Now()
	if n.cfg.NowFn != nil {
		now = n.cfg.NowFn()
	}
	r := Record{
		Topic:            topic,
		NodeID:           target,
		HLC:              n.hlc.Now(),
		Tombstone:        true,
		ObserverNodeID:   n.id,
		ObservedAtUnixMs: now.UnixMilli(),
	}
	signRecord(&r, n.priv)

	// Accumulate our own attestation locally and deliver ONLY if it crosses
	// quorum here — this node's attestation is ONE WITNESS, NOT A VERDICT.
	// Delivering it unconditionally would make the emitter K=1 while every peer
	// receiving it via plumtrees correctly waits for K distinct observers,
	// breaking the property stated on DefaultObserverQuorum: "a single rogue
	// anchor cannot evict a live peer". (The owner path, PublishTombstone,
	// stays K=1 by design: a node signing its own death needs no
	// corroboration.)
	if applied, _ := n.store.Apply(r); applied {
		n.recordAccepted(r)
	}

	// Broadcast unconditionally — NOT through Publish. Publish gates the send on
	// store.Apply returning applied=true, but an attestation below quorum
	// returns applied=false, so the first attestation of any target (all a lone
	// anchor can produce) would be applied locally and never sent. The whole
	// point of an attestation is to reach OTHER observers so THEY can count it
	// toward quorum; it must go on the wire regardless of local quorum state.
	n.plum.Broadcast(r)
	return nil
}

// SetObserverRoleCheck wires the application's anchor-role gate for
// observer attestations into the recordStore. The gate receives the
// claimed ObserverNodeID, the Sig-verified PubKey and the attestation's
// subject (the target it says is dead); it MUST verify the (NodeID,
// PubKey) binding against application trust state: loom node's InitSwarm
// wires observerCheck over its RoleTable, and orb's mesh fabric wires
// observerGate. Returning false from the gate rejects the attestation
// outright. Wire this once at startup, after that trust state has been
// initialised.
func (n *nodeImpl) SetObserverRoleCheck(fn func(observer NodeID, pubKey []byte, subject NodeID) bool) {
	n.store.SetObserverRoleCheck(fn)
}
