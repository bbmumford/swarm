// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

// relayFixture is the middle node of a chain a - self - c: a plumtrees
// engine whose peers are a and c, neither yet a tree edge, over a transport
// that records what it sends, and a store that synthesises a tombstone once
// two observers attest a target dead.
type relayFixture struct {
	e            *plumtreesEngine
	tp           *keepaliveTransport
	store        *recordStore
	privA, privC ed25519.PrivateKey
	a, c         NodeID
}

var relayTarget = NodeID("00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff")

func newRelayFixture(t *testing.T) *relayFixture {
	t.Helper()
	f := &relayFixture{tp: &keepaliveTransport{}, store: newRecordStore()}
	var err error
	if _, f.privA, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	if _, f.privC, err = ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	}
	f.a = nodeIDFromPub(f.privA.Public().(ed25519.PublicKey))
	f.c = nodeIDFromPub(f.privC.Public().(ed25519.PublicKey))
	f.store.SetObserverQuorum(2, time.Minute)
	f.store.SetObserverRoleCheck(acceptAllObservers)
	pt := newPeerTable(nil)
	pt.Ensure(f.a)
	pt.Ensure(f.c)
	f.e = newPlumtrees("self", f.store, pt, f.tp, NewHLC(), 4, nil, 0)
	return f
}

// receive hands the engine r as an eager push from the peer from.
func (f *relayFixture) receive(t *testing.T, from NodeID, r Record) {
	t.Helper()
	raw, err := encodeFrame(frameEagerPush(r, 8))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.e.ReceiveFrame(from, raw); err != nil {
		t.Fatal(err)
	}
}

// attestationsTo returns the observers of the attestations eager-pushed to id.
func (f *relayFixture) attestationsTo(id NodeID) []NodeID {
	f.tp.mu.Lock()
	defer f.tp.mu.Unlock()
	var out []NodeID
	for _, s := range f.tp.sent {
		if ep := s.frame.GetEager(); ep != nil && ep.Record != nil && s.to == id {
			out = append(out, recordFromProto(ep.Record).ObserverNodeID)
		}
	}
	return out
}

// A below-quorum attestation is relayed past the peer it came from, so the
// observer at the chain's other end can count it.
func TestABelowQuorumAttestationIsRelayedPastItsSender(t *testing.T) {
	f := newRelayFixture(t)
	f.receive(t, f.a, observerAttestation(t, f.privA, f.a, relayTarget, 10))
	if got := f.attestationsTo(f.c); len(got) != 1 || got[0] != f.a {
		t.Fatalf("c was sent the attestations of %v; want a's", got)
	}
	if got := f.attestationsTo(f.a); len(got) != 0 {
		t.Fatalf("a was sent back %v; want nothing", got)
	}
}

// When a's and c's attestations reach the middle node at once, each on its
// own goroutine, a's can be applied below quorum before its relay promotes
// any tree edge, and c's then crosses quorum here. c's attestation must still
// reach a, the other observer, or a never counts c and never synthesises the
// tombstone. The fixture holds that interleaving: a's attestation is in the
// store and no tree edge is promoted when c's arrives.
func TestAnAttestationThatCrossesQuorumReachesTheOtherObserver(t *testing.T) {
	f := newRelayFixture(t)
	if applied, _ := f.store.Apply(observerAttestation(t, f.privA, f.a, relayTarget, 10)); applied {
		t.Fatal("one attestation crossed a quorum of two")
	}
	f.receive(t, f.c, observerAttestation(t, f.privC, f.c, relayTarget, 11))
	if r, ok := f.store.getRaw(Topic("fleet.peer"), relayTarget); !ok || !r.Tombstone {
		t.Fatal("the second observer's attestation did not synthesise the tombstone here")
	}
	if got := f.attestationsTo(f.a); len(got) != 1 || got[0] != f.c {
		t.Fatalf("a was sent the attestations of %v; want c's, which a counts toward its own quorum", got)
	}
	if got := f.attestationsTo(f.c); len(got) != 0 {
		t.Fatalf("c was sent back %v; want nothing", got)
	}
}
