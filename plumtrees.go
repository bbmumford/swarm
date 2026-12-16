// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"crypto/ed25519"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbmumford/swarm/gossip"
	"github.com/bbmumford/swarm/netpolicy"
	pb "github.com/bbmumford/swarm/proto/pb"
)

// plumtreesEngine implements the Plumtrees epidemic broadcast protocol:
//   - eager push along tree edges (deterministic delivery)
//   - lazy push (IHave) to non-tree edges (redundancy + repair)
//   - graft/prune for partial-tree healing
//
// Tree-edge selection: prefer first-source-seen peer until proven slower.
// Tree degree is bounded by Config.TreeDegree.
type plumtreesEngine struct {
	localID  NodeID
	store    *recordStore
	peers    *peerTable
	tport    Transport
	hlc      *HLC
	treeDeg  int
	eagerTTL uint32
	nowFn    func() time.Time

	// missingIHaves tracks records announced via IHave but not yet received
	// via eager push. After grace period, we GRAFT to the announcer.
	// Bounded by maxPendingIHaves (drop-new beyond the cap — anti-entropy
	// recovers anything a dropped announcement covered); entries are
	// expired by processGrafts after ihaveEntryTTL so grafted-but-never-
	// answered entries cannot accumulate forever.
	missingMu     sync.Mutex
	missingIHaves map[ihaveKey]*ihaveEntry
	graftDelay    time.Duration
	maxIHaves     int

	// gate applies the inbound admission checks (size/skew/binding/trust)
	// to records arriving via eager push. Set via SetInboundGate.
	gate *inboundGate

	paused    atomic.Bool
	merkle    *merkleEngine
	onApplied func(r Record)

	// broadcasts holds the broadcasts already delivered and forwarded, so a
	// copy arriving over a second path is dropped (handleBroadcast);
	// onBroadcast hands a new one to the Node's subscribers.
	broadcasts  seenBroadcasts
	onBroadcast func(r Record)

	// Point-to-point content fetch handlers. Installed by Wire() so the
	// transport-routed Frame_FetchReq / Frame_FetchResp frames dispatch
	// to the ContentTopic implementation without exposing the node's
	// internals on the public Transport interface.
	onFetchReq  func(from NodeID, req *pb.ContentFetchRequest)
	onFetchResp func(from NodeID, resp *pb.ContentFetchResponse)

	// onRequest and onResponse take request-response frames (request.go).
	onRequest  func(from NodeID, req *pb.TopicRequest)
	onResponse func(from NodeID, resp *pb.TopicResponse)

	// policy gives each peer's keepalive interval, missed-keepalive limit
	// and RTT ceiling; onLiveness hears each demotion and return. Both are
	// set by SetLiveness (keepalive.go); with no policy the engine sends no
	// keepalives and seeds the tree without regard to RTT.
	policy     *netpolicy.Engine
	onLiveness func(NodeID, bool, time.Duration)

	// onDelivery hears each keepalive answered (true) and each probe found
	// unanswered (false); SetDelivery (keepalive.go) sets it, and nil
	// reports nothing.
	onDelivery func(NodeID, bool)
}

type ihaveKey struct {
	topic  Topic
	nodeID NodeID
	// key is the origin's slot within the topic (Record.Key). Two
	// announcements from one node at the same HLC for different slots are
	// distinct pending grafts, so this field is part of the identity.
	key string
	hlc uint64
}

type ihaveEntry struct {
	announcer NodeID
	bodyHash  [32]byte
	seenAt    time.Time
	grafted   bool
}

func newPlumtrees(localID NodeID, store *recordStore, peers *peerTable, tport Transport, hlc *HLC, treeDeg int, nowFn func() time.Time, graftDelay time.Duration) *plumtreesEngine {
	if treeDeg <= 0 {
		treeDeg = 4
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if graftDelay <= 0 {
		graftDelay = 200 * time.Millisecond
	}
	return &plumtreesEngine{
		localID:       localID,
		store:         store,
		peers:         peers,
		tport:         tport,
		hlc:           hlc,
		treeDeg:       treeDeg,
		eagerTTL:      8, // bounded fan-out
		nowFn:         nowFn,
		missingIHaves: make(map[ihaveKey]*ihaveEntry),
		graftDelay:    graftDelay,
		maxIHaves:     4096,
	}
}

// ihaveEntryTTL bounds how long a missing-IHave entry (grafted or not) may
// live before processGrafts expires it. Long enough for a graft round-trip
// plus retries; short enough that a flood or an unanswered graft cannot
// grow the tracker without bound.
const ihaveEntryTTL = 30 * time.Second

// SetInboundGate installs the shared pre-store admission gate.
func (e *plumtreesEngine) SetInboundGate(g *inboundGate) { e.gate = g }

// SetMaxPendingIHaves overrides the missing-IHave tracker cap (0 keeps the
// default).
func (e *plumtreesEngine) SetMaxPendingIHaves(n int) {
	if n > 0 {
		e.maxIHaves = n
	}
}

// maxTreeEdges bounds inbound-driven tree-edge promotion (graft/eager).
// Self-initiated promotion is already bounded by treeDeg in bestTreeEdges;
// this cap stops a peer set from graft-flooding the edge set into
// all-peers fan-out. 4× degree leaves plumtree healing room.
func (e *plumtreesEngine) maxTreeEdges() int { return e.treeDeg * 4 }

// promoteTreeEdgeBounded promotes from to a tree edge unless the bound is
// reached (already-edge peers always stay). A peer demoted for missed
// keepalives stays out: only its answer to a keepalive returns it, so a graft
// cannot put a silent peer straight back into eager push.
func (e *plumtreesEngine) promoteTreeEdgeBounded(from NodeID) {
	for _, edge := range e.peers.TreeEdges() {
		if edge == from {
			return
		}
	}
	if _, demoted := e.peers.liveness(from); demoted {
		return
	}
	if len(e.peers.TreeEdges()) >= e.maxTreeEdges() {
		return
	}
	e.peers.SetTreeEdge(from, true)
}

// Publish broadcasts a freshly-signed Record. Called by Node.Publish after
// HLC stamp + signature.
func (e *plumtreesEngine) Publish(r Record) {
	// Apply locally first so we don't echo it back to ourselves.
	if applied, _ := e.store.Apply(r); !applied {
		return // we already have a newer record for this slot
	}
	e.eagerPushToTreeEdges(r)
	e.lazyPushToNonTreeEdges(r)
}

// Broadcast pushes r to peers WITHOUT the store.Apply gate that Publish uses.
//
// Publish couples "did applying this change the store?" with "is this worth
// sending?" — correct for OverwriteMerge records, where applied=false means "I
// already hold this or newer, don't echo it". It is WRONG for an observer
// attestation: Apply returns applied=false for every attestation below quorum,
// yet that attestation is exactly what must reach OTHER observers so they can
// count it toward THEIR quorum. Routed through Publish, the first attestation of
// any target — the only kind a lone anchor can produce — would be applied
// locally and never sent, so no target would accumulate K distinct observers on
// any node. Its callers are nodeImpl.PublishObserverTombstone and
// nodeImpl.SetPartition, which broadcasts the rebind tombstones it has already
// applied itself.
//
// The caller owns the decision that r is novel and worth propagating. Use this
// only for records where local-apply status must not gate the broadcast.
func (e *plumtreesEngine) Broadcast(r Record) {
	e.eagerPushToTreeEdges(r)
	e.lazyPushToNonTreeEdges(r)
}

// ReceiveFrame is the entry point from the transport layer. It dispatches
// to the appropriate handler based on the Frame's kind.
func (e *plumtreesEngine) ReceiveFrame(from NodeID, raw []byte) error {
	f, err := decodeFrame(raw)
	if err != nil {
		return err
	}

	switch k := f.Kind.(type) {
	case *pb.Frame_Eager:
		return e.handleEager(from, k.Eager)
	case *pb.Frame_Ihave:
		return e.handleIHave(from, k.Ihave)
	case *pb.Frame_Graft:
		return e.handleGraft(from, k.Graft)
	case *pb.Frame_Prune:
		return e.handlePrune(from, k.Prune)
	case *pb.Frame_Merkle:
		if e.merkle != nil {
			e.merkle.HandleProbe(from, k.Merkle)
		}
		return nil
	case *pb.Frame_MerkleRange:
		if e.merkle != nil {
			e.merkle.HandleRange(from, e.hlc, k.MerkleRange)
		}
		return nil
	case *pb.Frame_IbltSketch:
		if e.merkle != nil {
			e.merkle.HandleSketch(from, k.IbltSketch)
		}
		return nil
	case *pb.Frame_IbltWant:
		if e.merkle != nil {
			e.merkle.HandleWant(from, k.IbltWant)
		}
		return nil
	case *pb.Frame_Keepalive:
		return e.handleKeepalive(from, k.Keepalive)
	case *pb.Frame_FetchReq:
		if e.onFetchReq != nil {
			e.onFetchReq(from, k.FetchReq)
		}
		return nil
	case *pb.Frame_FetchResp:
		if e.onFetchResp != nil {
			e.onFetchResp(from, k.FetchResp)
		}
		return nil
	case *pb.Frame_Request:
		if e.onRequest != nil {
			e.onRequest(from, k.Request)
		}
		return nil
	case *pb.Frame_Response:
		if e.onResponse != nil {
			e.onResponse(from, k.Response)
		}
		return nil
	default:
		return nil
	}
}

// SetFetchHandlers installs the point-to-point content fetch dispatchers.
// Wire() calls this after the ContentTopic is constructed; production code
// should not call it directly.
func (e *plumtreesEngine) SetFetchHandlers(req func(NodeID, *pb.ContentFetchRequest), resp func(NodeID, *pb.ContentFetchResponse)) {
	e.onFetchReq = req
	e.onFetchResp = resp
}

// SetMerkle wires the merkle engine for inbound probe + range handling.
func (e *plumtreesEngine) SetMerkle(m *merkleEngine) {
	e.merkle = m
}

// SetOnApplied registers a callback invoked after a remote record is
// successfully applied to the local store. Used by the Node to deliver
// records to topic subscribers; not invoked for local publishes (those
// are delivered directly inside Node.Publish).
func (e *plumtreesEngine) SetOnApplied(fn func(r Record)) {
	e.onApplied = fn
}

// handleEager processes an EagerPush frame.
//
// If this is the first time we've seen this (topic, node_id, hlc), we
// apply the record locally and forward to other tree edges (modulo TTL).
//
// If we already had it, we PRUNE the sender — they're a redundant tree edge.
func (e *plumtreesEngine) handleEager(from NodeID, ep *pb.EagerPush) error {
	if ep.Record == nil {
		return nil
	}
	r := recordFromProto(ep.Record)

	// Verify signature against the public key embedded in the record. The
	// application's NodeID encoding may not be reversible to the public
	// key (e.g. fingerprint schemes), so the sender stamps PubKey on
	// every signed record. signableBytes covers PubKey so an attacker
	// cannot swap the claimed key on a captured record.
	if len(r.PubKey) != ed25519.PublicKeySize || !verifyRecord(r, ed25519.PublicKey(r.PubKey)) {
		return nil // drop malformed/forged records silently
	}

	// Pre-store admission: size / clock-skew / key-binding / trust. Runs
	// after signature verification, before anything can touch the store
	// or the local clock.
	if e.gate != nil && e.gate.Admit(r) != nil {
		return nil
	}

	// Observe HLC for future stamps
	e.hlc.Observe(r.HLC)

	if r.Broadcast {
		e.handleBroadcast(from, r, ep.Ttl)
		return nil
	}

	applied, replaced, accumulated := e.store.ApplyExt(r)

	// Observer-attestation relay: a below-quorum attestation returns
	// applied=false yet MUST keep travelling — every observer that fails
	// to see it is an observer that can never count it toward quorum, and
	// on sparse topologies one hop from the emitter reaches almost
	// nobody. Relay exactly the FRESH ones (accumulated=true): supersede
	// dedup in the store guarantees each attestation forwards at most
	// once per node, so the flood terminates.
	//
	// The relay must run bestTreeEdges (which PROMOTES up to the degree
	// budget) rather than raw eagerForward: a relay node with no tree
	// edges yet would otherwise forward to nobody, and the lazy path
	// cannot recover attestations — handleGraft serves record slots, and
	// attestations live in the witness sets, not the slots.
	if !applied && accumulated && r.IsObserverAttestation() {
		if ep.Ttl > 1 {
			e.relayAttestation(from, r, ep.Ttl-1)
		}
		return nil
	}

	if !applied && replaced {
		// We had a newer or equal record. The sender is a redundant
		// tree edge — prune them for this topic.
		e.sendPrune(from, r.Topic)
		return nil
	}
	if !applied {
		return nil
	}

	// Promote sender to tree edge if not already (Plumtrees: first-source
	// wins), bounded so inbound traffic cannot inflate the edge set into
	// all-peers fan-out.
	e.promoteTreeEdgeBounded(from)

	// Clear any pending IHave for this record
	e.missingMu.Lock()
	delete(e.missingIHaves, ihaveKey{r.Topic, r.NodeID, r.Key, r.HLC})
	e.missingMu.Unlock()

	// Notify Node so it delivers the record to topic subscribers.
	if e.onApplied != nil {
		e.onApplied(r)
	}

	// Forward to OTHER tree edges (not back to sender), decrement TTL. An
	// attestation that crossed quorum here is still one every other observer
	// must count, so it travels as the below-quorum relay above does: the
	// relay of another attestation, handled on its own goroutine, may not
	// have promoted this node's tree edges yet, and eagerForward over the
	// edges already held would then send it to nobody.
	if ep.Ttl > 1 {
		if r.IsObserverAttestation() {
			e.relayAttestation(from, r, ep.Ttl-1)
		} else {
			e.eagerForward(from, r, ep.Ttl-1)
		}
	}
	// Also lazy-push to non-tree edges
	e.lazyPushToNonTreeEdges(r)
	return nil
}

// relayAttestation eager-pushes the observer attestation r, with ttl, to
// every tree edge bestTreeEdges holds or promotes except from. handleEager
// relays each fresh attestation this way, below quorum or crossing it, so
// it reaches the observers beyond this node whatever tree edges this node
// had promoted when it arrived.
func (e *plumtreesEngine) relayAttestation(from NodeID, r Record, ttl uint32) {
	frame, err := encodeFrame(frameEagerPush(r, ttl))
	if err != nil {
		return
	}
	for _, edge := range e.bestTreeEdges() {
		if edge == from {
			continue
		}
		_ = e.tport.Send(edge, frame)
	}
}

// handleIHave processes a lazy-push announcement.
//
// If we already have the record (or newer), ignore.
// Otherwise, record the IHave and schedule a GRAFT request after graftDelay.
//
// On a topic with its own merge rule (Config.TopicMerge) "newer" is not
// "higher HLC": the announced record may win with a lower stamp, so only the
// very stamp already held is ignored, and the graft's reply is merged by the
// store's rule.
func (e *plumtreesEngine) handleIHave(from NodeID, ih *pb.IHave) error {
	topic := Topic(ih.Topic)
	nodeID := NodeID(ih.NodeId)
	// getRaw: a tombstoned slot still counts as "have" — the public Get
	// hides tombstones, which would make us re-graft records our
	// tombstone already supersedes.
	if cur, ok := e.store.getRawKeyed(topic, nodeID, ih.Key); ok {
		if cur.HLC == ih.Hlc || (cur.HLC > ih.Hlc && !e.store.hasMerge(topic)) {
			return nil
		}
	}

	key := ihaveKey{topic, nodeID, ih.Key, ih.Hlc}
	var bh [32]byte
	copy(bh[:], ih.BodyHash)

	e.missingMu.Lock()
	if existing, ok := e.missingIHaves[key]; ok {
		// Already tracked; first announcer keeps priority
		_ = existing
	} else if len(e.missingIHaves) >= e.maxIHaves {
		// Cap: an IHave flood (distinct unsigned announcements are free
		// to fabricate) must not grow this map without bound. Dropped
		// announcements cost nothing durable — merkle anti-entropy
		// recovers any real record they covered.
	} else {
		e.missingIHaves[key] = &ihaveEntry{
			announcer: from,
			bodyHash:  bh,
			seenAt:    e.nowFn(),
		}
	}
	e.missingMu.Unlock()
	return nil
}

// handleGraft is invoked when a peer wants us to upgrade them to a tree
// edge for a specific record they're missing. We promote them + send
// the record they want via eager push.
func (e *plumtreesEngine) handleGraft(from NodeID, g *pb.Graft) error {
	// Bounded promotion: an unauthenticated GRAFT must not be a free
	// ticket into unbounded eager fan-out.
	e.promoteTreeEdgeBounded(from)
	topic := Topic(g.Topic)
	nodeID := NodeID(g.NodeId)
	// getRawKeyed: tombstones must be serveable — a grafting peer asking
	// about a dead node needs the tombstone, not silence — and the GRAFT
	// names WHICH slot it wants.
	//
	// 🛑 Serving the keyless slot here regardless of g.Key looks harmless
	// (the record sent is genuine and lands correctly on the requester)
	// but it silently breaks lazy-push repair for every keyed record: the
	// requester never receives the slot it grafted for, re-announces, and
	// grafts again. Convergence then depends entirely on eager push and
	// Merkle anti-entropy, with no error anywhere. A GRAFT for a keyless
	// record carries no key, decodes as "", and asks for the keyless slot.
	r, ok := e.store.getRawKeyed(topic, nodeID, g.Key)
	if !ok || len(r.Sig) == 0 {
		// Nothing stored, or a consumer-local synthesised tombstone —
		// synth records never travel (receivers cannot verify them).
		return nil
	}
	frame, _ := encodeFrame(frameEagerPush(r, e.eagerTTL))
	_ = e.tport.Send(from, frame)
	return nil
}

// handlePrune demotes the sender from tree-edge status. Prune is currently
// global per-peer rather than topic-scoped.
func (e *plumtreesEngine) handlePrune(from NodeID, p *pb.Prune) error {
	e.peers.SetTreeEdge(from, false)
	_ = p
	return nil
}

// Tick is called periodically by the Node to drive lazy-push timeouts and
// tree-edge liveness: it grafts each record an IHave announced that eager push
// has not delivered within the grace period, and sends each keepalive whose
// interval has passed (keepaliveTick).
//
// Tick continues firing while the engine is paused — graft processing is
// considered correctness-critical (without it, lazy-only paths never heal),
// and a keepalive is what keeps a silent peer out of eager push. Merkle
// anti-entropy probes are suppressed during pause via the merkleEngine
// directly.
func (e *plumtreesEngine) Tick(now time.Time) {
	e.processGrafts(now)
	e.keepaliveTick(now)
}

// processGrafts checks for IHaves whose grace period has elapsed and
// issues GRAFT frames to the announcer.
func (e *plumtreesEngine) processGrafts(now time.Time) {
	e.missingMu.Lock()
	defer e.missingMu.Unlock()

	for key, entry := range e.missingIHaves {
		// Expire stale entries — grafted-but-never-answered entries
		// previously lived forever, an unbounded leak under churn.
		// Anti-entropy owns recovery beyond this window.
		if now.Sub(entry.seenAt) > ihaveEntryTTL {
			delete(e.missingIHaves, key)
			continue
		}
		if entry.grafted {
			continue
		}
		if now.Sub(entry.seenAt) < e.graftDelay {
			continue
		}
		frame, _ := encodeFrame(frameGraft(key.topic, key.nodeID, key.key, key.hlc))
		_ = e.tport.Send(entry.announcer, frame)
		entry.grafted = true
	}
}

// ---------- Push logic ----------

func (e *plumtreesEngine) eagerPushToTreeEdges(r Record) {
	frame, err := encodeFrame(frameEagerPush(r, e.eagerTTL))
	if err != nil {
		return
	}
	for _, edge := range e.bestTreeEdges() {
		_ = e.tport.Send(edge, frame)
	}
}

// forwardRepaired starts the rumor for a record merkleEngine.HandleRange
// applied as new: an eager push at the full TTL to the tree edges
// bestTreeEdges returns, from excepted because the range came from it, then
// a lazy push to the non-tree edges, as Publish does for a local record. A
// pending IHave for the record is cleared as handleEager clears it, since
// the record is now held. It runs inside HandleRange, so no forwarding
// outlives the frame that carried the record.
func (e *plumtreesEngine) forwardRepaired(from NodeID, r Record) {
	e.missingMu.Lock()
	delete(e.missingIHaves, ihaveKey{r.Topic, r.NodeID, r.Key, r.HLC})
	e.missingMu.Unlock()

	frame, err := encodeFrame(frameEagerPush(r, e.eagerTTL))
	if err == nil {
		for _, edge := range e.bestTreeEdges() {
			if edge == from {
				continue
			}
			_ = e.tport.Send(edge, frame)
		}
	}
	e.lazyPushToNonTreeEdges(r)
}

func (e *plumtreesEngine) eagerForward(except NodeID, r Record, ttl uint32) {
	frame, err := encodeFrame(frameEagerPush(r, ttl))
	if err != nil {
		return
	}
	for _, edge := range e.peers.TreeEdges() {
		if edge == except {
			continue
		}
		_ = e.tport.Send(edge, frame)
	}
}

func (e *plumtreesEngine) lazyPushToNonTreeEdges(r Record) {
	// Suppress lazy push during pause — eager-push still flows because
	// it's the correctness path; lazy push is purely redundancy.
	if e.paused.Load() {
		return
	}
	bh := bodyHash(r)
	frame, err := encodeFrame(frameIHave(r.Topic, r.NodeID, r.Key, r.HLC, bh))
	if err != nil {
		return
	}
	for _, p := range e.peers.NonTreeEdges() {
		// Backpressure: cap the rate of IHaves to slow peers via the
		// peer's adaptive interval. Each enqueue prunes older entries
		// first so a recovered peer's queue refills.
		interval := e.peers.Snapshot(p).AdaptiveInterval
		if interval <= 0 {
			interval = time.Second
		}
		entry := lazyEntry{topic: r.Topic, nodeID: r.NodeID, hlc: r.HLC, bodyHash: bh}
		if !e.peers.EnqueueLazy(p, entry, interval, e.nowFn) {
			continue
		}
		// Bandwidth cap: skip the send when the peer's token bucket is
		// exhausted. The entry stays queued so a future flush can retry
		// once tokens refill.
		if !e.peers.ConsumeTokens(p, int64(len(frame)), e.nowFn) {
			continue
		}
		_ = e.tport.Send(p, frame)
	}
}

// SetPaused flips the engine's pause state. While paused, lazy push and
// merkle probes are suppressed; eager push and graft processing continue.
func (e *plumtreesEngine) SetPaused(paused bool) {
	e.paused.Store(paused)
}

// bestTreeEdges returns the set of peers we eagerly push to. If the
// current tree-edge set is below treeTarget, we promote additional non-tree
// peers up to it, never one demoted for missed keepalives. A peer whose
// smoothed RTT is above its profile's RTT ceiling is promoted only after
// every peer within it; then the order honors PerPeerConfig.PriorityClass
// (descending), so high-priority peers (anchors, edge services) become tree
// edges before low-priority peers; within a class it follows hypercubeRank,
// cube neighbours first, with NodeID as a deterministic tiebreaker.
func (e *plumtreesEngine) bestTreeEdges() []NodeID {
	cur := e.peers.TreeEdges()
	all := e.peers.candidates()
	target := e.treeTarget(len(cur) + len(all))
	if len(cur) >= target {
		return cur
	}

	slow := e.overCeiling(all)
	rank := hypercubeRank(e.localID, append(append([]NodeID(nil), cur...), all...))
	sort.Slice(all, func(i, j int) bool {
		if si, sj := slow[all[i]], slow[all[j]]; si != sj {
			return sj
		}
		pi := e.peers.Snapshot(all[i]).PriorityClass
		pj := e.peers.Snapshot(all[j]).PriorityClass
		if pi != pj {
			return pi > pj
		}
		if ri, rj := rank[all[i]], rank[all[j]]; ri != rj {
			return ri < rj
		}
		return all[i] < all[j]
	})

	need := target - len(cur)
	for i := 0; i < need && i < len(all); i++ {
		e.peers.SetTreeEdge(all[i], true)
		cur = append(cur, all[i])
	}
	return cur
}

// treeTarget is how many tree edges bestTreeEdges seeds among peers known
// peers: TreeDegree, raised to the hypercube's dimension count when that is
// larger, since an eager graph missing a dimension's edges splits the cube
// into blocks no eager push crosses; capped at maxTreeEdges, the bound
// inbound promotion keeps too.
func (e *plumtreesEngine) treeTarget(peers int) int {
	t := e.treeDeg
	if d := gossip.Dims(peers + 1); d > t {
		t = d
	}
	if m := e.maxTreeEdges(); t > m {
		t = m
	}
	return t
}

// sendPrune notifies a peer to demote us from tree-edge status.
func (e *plumtreesEngine) sendPrune(to NodeID, topic Topic) {
	frame, err := encodeFrame(framePrune(topic))
	if err != nil {
		return
	}
	_ = e.tport.Send(to, frame)
}
