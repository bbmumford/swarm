// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/bbmumford/swarm/netpolicy"
	pb "github.com/bbmumford/swarm/proto/pb"
)

// keepaliveTransport records every frame sent, for the keepalive tests to
// read back; it delivers nothing.
type keepaliveTransport struct {
	mu   sync.Mutex
	sent []sentFrame
}

type sentFrame struct {
	to    NodeID
	frame *pb.Frame
}

func (t *keepaliveTransport) LocalID() NodeID                { return "self" }
func (t *keepaliveTransport) Broadcast([]byte) error         { return nil }
func (t *keepaliveTransport) Peers() []NodeID                { return nil }
func (t *keepaliveTransport) OnReceive(func(NodeID, []byte)) {}
func (t *keepaliveTransport) OnPeerJoin(func(NodeID))        {}
func (t *keepaliveTransport) OnPeerLeave(func(NodeID))       {}
func (t *keepaliveTransport) Send(to NodeID, frame []byte) error {
	f, err := decodeFrame(frame)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.sent = append(t.sent, sentFrame{to, f})
	t.mu.Unlock()
	return nil
}

// keepalives returns the Keepalive frames sent to id since the last call.
func (t *keepaliveTransport) keepalives(id NodeID) []*pb.Keepalive {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []*pb.Keepalive
	rest := t.sent[:0]
	for _, s := range t.sent {
		if k := s.frame.GetKeepalive(); k != nil && s.to == id {
			out = append(out, k)
			continue
		}
		rest = append(rest, s)
	}
	t.sent = rest
	return out
}

type liveFixture struct {
	t      *testing.T
	e      *plumtreesEngine
	tp     *keepaliveTransport
	policy *netpolicy.Engine
	now    time.Time
	events []string
}

// newLiveFixture is a plumtrees engine of tree degree 2 over peers, resolving
// the graded table's fallback profile (keepalive every 15 s, demotion after 3
// misses, RTT ceiling 250 ms), with a clock the test moves.
func newLiveFixture(t *testing.T, cfg func(NodeID) PerPeerConfig, peers ...NodeID) *liveFixture {
	t.Helper()
	f := &liveFixture{t: t, tp: &keepaliveTransport{}, now: time.Unix(1_000_000, 0)}
	clock := func() time.Time { return f.now }
	pt := newPeerTable(cfg)
	for _, p := range peers {
		pt.Ensure(p)
	}
	f.e = newPlumtrees("self", newRecordStore(), pt, f.tp, NewHLC(), 2, clock, 0)
	policy, err := netpolicy.New(netpolicy.GradedTable(), clock)
	if err != nil {
		t.Fatalf("netpolicy.New: %v", err)
	}
	f.policy = policy
	f.e.SetLiveness(policy, func(id NodeID, demoted bool, _ time.Duration) {
		if demoted {
			f.events = append(f.events, string(id)+" demoted")
		} else {
			f.events = append(f.events, string(id)+" restored")
		}
	})
	return f
}

func (f *liveFixture) tickAfter(d time.Duration) {
	f.now = f.now.Add(d)
	f.e.Tick(f.now)
}

// probe returns the nonce of the one probe sent to id since the last read,
// failing when there is not exactly one.
func (f *liveFixture) probe(id NodeID) uint64 {
	f.t.Helper()
	ks := f.tp.keepalives(id)
	if len(ks) != 1 || ks[0].GetReply() || ks[0].GetNonce() == 0 {
		f.t.Fatalf("probes to %s: %v, want one with a nonce", id, ks)
	}
	return ks[0].GetNonce()
}

func (f *liveFixture) answer(id NodeID, nonce uint64, after time.Duration) {
	f.t.Helper()
	f.now = f.now.Add(after)
	raw, err := encodeFrame(frameKeepalive(nonce, true))
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.e.ReceiveFrame(id, raw); err != nil {
		f.t.Fatalf("ReceiveFrame: %v", err)
	}
}

func (f *liveFixture) isTreeEdge(id NodeID) bool {
	for _, e := range f.e.peers.TreeEdges() {
		if e == id {
			return true
		}
	}
	return false
}

// demote makes id a tree edge that has answered once, then lets it miss the
// limit.
func (f *liveFixture) demote(id NodeID) {
	f.t.Helper()
	f.e.peers.SetTreeEdge(id, true)
	f.tickAfter(0)
	f.answer(id, f.probe(id), 50*time.Millisecond)
	for i := 0; i < 4; i++ {
		f.tickAfter(15 * time.Second)
	}
	if _, demoted := f.e.peers.liveness(id); !demoted {
		f.t.Fatalf("%s not demoted after four silent intervals", id)
	}
	f.tp.keepalives(id)
}

func TestAKeepaliveIsAnsweredWithItsNonce(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	raw, _ := encodeFrame(frameKeepalive(42, false))
	if err := f.e.ReceiveFrame("a", raw); err != nil {
		t.Fatal(err)
	}
	ks := f.tp.keepalives("a")
	if len(ks) != 1 || ks[0].GetNonce() != 42 || !ks[0].GetReply() {
		t.Fatalf("answer to a probe: %v, want one reply carrying 42", ks)
	}
	raw, _ = encodeFrame(frameKeepalive(0, false))
	_ = f.e.ReceiveFrame("a", raw)
	if ks := f.tp.keepalives("a"); len(ks) != 0 {
		t.Fatalf("a keepalive with nonce 0 was answered: %v", ks)
	}
}

func TestATreeEdgeIsProbedOnceEachInterval(t *testing.T) {
	f := newLiveFixture(t, nil, "a", "b")
	f.e.peers.SetTreeEdge("a", true)
	f.tickAfter(0)
	f.probe("a")
	f.tickAfter(10 * time.Second)
	if ks := f.tp.keepalives("a"); len(ks) != 0 {
		t.Fatalf("probed again after 10s: %v", ks)
	}
	f.tickAfter(5 * time.Second)
	f.probe("a")
	if ks := f.tp.keepalives("b"); len(ks) != 0 {
		t.Fatalf("a peer that is not a tree edge was probed: %v", ks)
	}
}

func TestAnAnswerSmoothsTheRTT(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	f.e.peers.SetTreeEdge("a", true)
	f.tickAfter(0)
	f.answer("a", f.probe("a"), 100*time.Millisecond)
	if srtt, _ := f.e.peers.liveness("a"); srtt != 100*time.Millisecond {
		t.Fatalf("first sample: srtt %v, want 100ms", srtt)
	}
	f.tickAfter(15 * time.Second)
	f.answer("a", f.probe("a"), 180*time.Millisecond)
	if srtt, _ := f.e.peers.liveness("a"); srtt != 110*time.Millisecond {
		t.Fatalf("second sample: srtt %v, want 110ms (an eighth of the way to 180ms)", srtt)
	}
}

func TestAnAnswerWithAnUnsentNonceChangesNothing(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	f.e.peers.SetTreeEdge("a", true)
	f.tickAfter(0)
	n := f.probe("a")
	f.answer("a", n+1000, 100*time.Millisecond)
	if srtt, _ := f.e.peers.liveness("a"); srtt != 0 {
		t.Fatalf("an answer with an unsent nonce set srtt %v", srtt)
	}
	f.tickAfter(15 * time.Second)
	f.tickAfter(15 * time.Second)
	f.tp.keepalives("a")
	f.answer("a", n, 0)
	if srtt, _ := f.e.peers.liveness("a"); srtt != 0 {
		t.Fatalf("an answer to a superseded probe set srtt %v", srtt)
	}
	f.tickAfter(15 * time.Second)
	if _, demoted := f.e.peers.liveness("a"); !demoted || f.isTreeEdge("a") {
		t.Fatalf("answers with an unsent and a superseded nonce cleared the misses: not demoted after three")
	}
}

func TestAPeerIsDemotedAfterItsMissedKeepalives(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	f.e.peers.SetTreeEdge("a", true)
	f.tickAfter(0)
	f.answer("a", f.probe("a"), 50*time.Millisecond)
	f.tickAfter(15 * time.Second)
	f.tickAfter(15 * time.Second)
	f.tickAfter(15 * time.Second)
	if _, demoted := f.e.peers.liveness("a"); demoted || !f.isTreeEdge("a") {
		t.Fatalf("demoted after two misses")
	}
	f.tickAfter(15 * time.Second)
	if _, demoted := f.e.peers.liveness("a"); !demoted || f.isTreeEdge("a") {
		t.Fatalf("not demoted out of the tree after three misses")
	}
	if len(f.events) != 1 || f.events[0] != "a demoted" {
		t.Fatalf("liveness events %v, want [a demoted]", f.events)
	}
}

func TestAPeerThatNeverAnswersIsDemotedAfterItsMissedKeepalives(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	f.e.peers.SetTreeEdge("a", true)
	f.tickAfter(0)
	f.tickAfter(15 * time.Second)
	f.tickAfter(15 * time.Second)
	if _, demoted := f.e.peers.liveness("a"); demoted || !f.isTreeEdge("a") {
		t.Fatalf("demoted after two misses")
	}
	f.tickAfter(15 * time.Second)
	if _, demoted := f.e.peers.liveness("a"); !demoted || f.isTreeEdge("a") {
		t.Fatalf("a peer that never answered a keepalive was not demoted out of the tree after three misses")
	}
	if len(f.events) != 1 || f.events[0] != "a demoted" {
		t.Fatalf("liveness events %v, want [a demoted]", f.events)
	}
}

// favour gives peer the highest priority class, so bestTreeEdges would seed it
// first if nothing else kept it out.
func favour(peer NodeID) func(NodeID) PerPeerConfig {
	return func(id NodeID) PerPeerConfig {
		c := DefaultPerPeerConfig()
		if id == peer {
			c.PriorityClass = 9
		}
		return c
	}
}

func TestADemotedPeerIsNotSeededIntoTheTreeAndIsStillProbed(t *testing.T) {
	f := newLiveFixture(t, favour("a"), "a", "b", "c")
	f.demote("a")
	edges := f.e.bestTreeEdges()
	for _, e := range edges {
		if e == "a" {
			t.Fatalf("bestTreeEdges seeded the demoted peer: %v", edges)
		}
	}
	if len(edges) != 2 {
		t.Fatalf("bestTreeEdges %v, want the two live peers", edges)
	}
	f.tickAfter(15 * time.Second)
	f.probe("a")
}

func TestADemotedPeerThatAnswersReturnsToTheCandidates(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	f.demote("a")
	f.tickAfter(15 * time.Second)
	f.answer("a", f.probe("a"), 60*time.Millisecond)
	if _, demoted := f.e.peers.liveness("a"); demoted {
		t.Fatalf("still demoted after answering")
	}
	if got := f.e.bestTreeEdges(); len(got) != 1 || got[0] != "a" {
		t.Fatalf("bestTreeEdges %v, want the returned peer", got)
	}
	if len(f.events) != 2 || f.events[1] != "a restored" {
		t.Fatalf("liveness events %v, want a demotion then a return", f.events)
	}
}

func TestAGraftDoesNotReturnADemotedPeerToTheTree(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	f.demote("a")
	raw, _ := encodeFrame(frameGraft("topic", "origin", "", 1))
	if err := f.e.ReceiveFrame("a", raw); err != nil {
		t.Fatal(err)
	}
	if f.isTreeEdge("a") {
		t.Fatalf("a graft promoted a demoted peer")
	}
}

func TestAPeerAboveTheRTTCeilingIsSeededLast(t *testing.T) {
	for _, tc := range []struct {
		rtt    time.Duration
		chosen bool
	}{{100 * time.Millisecond, true}, {400 * time.Millisecond, false}} {
		f := newLiveFixture(t, favour("a"), "a", "b", "c")
		f.e.peers.SetTreeEdge("a", true)
		f.tickAfter(0)
		f.answer("a", f.probe("a"), tc.rtt)
		f.e.peers.SetTreeEdge("a", false)
		chosen := false
		for _, e := range f.e.bestTreeEdges() {
			chosen = chosen || e == "a"
		}
		if chosen != tc.chosen {
			t.Fatalf("srtt %v: the highest-priority peer chosen %v, want %v", tc.rtt, chosen, tc.chosen)
		}
	}
}

func TestAPeerOverrideSetsThatPeersKeepaliveInterval(t *testing.T) {
	f := newLiveFixture(t, nil, "a")
	if err := f.policy.SetPeerOverride("a", "test", netpolicy.GradedTable().Profiles[netpolicy.LinkCellular]); err != nil {
		t.Fatal(err)
	}
	f.e.peers.SetTreeEdge("a", true)
	f.tickAfter(0)
	f.probe("a")
	f.tickAfter(15 * time.Second)
	if ks := f.tp.keepalives("a"); len(ks) != 0 {
		t.Fatalf("probed at the fallback's 15s despite a 30s override: %v", ks)
	}
	f.tickAfter(15 * time.Second)
	f.probe("a")
}

func TestANodeWithoutAPolicyResolvesTheGradedTable(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(Config{PrivKey: priv, TrustCheck: func(Record) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := Wire(n, &keepaliveTransport{}); err != nil {
		t.Fatal(err)
	}
	impl := n.(*nodeImpl)
	if impl.plum.policy == nil || impl.plum.policy.Current().Link != netpolicy.LinkWiFi {
		t.Fatalf("a node with no NetworkPolicy has no graded engine")
	}
}
