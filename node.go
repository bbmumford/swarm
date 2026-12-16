// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"context"
	"crypto/ed25519"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbmumford/swarm/netpolicy"
)

// nodeImpl is the concrete swarm.Node implementation.
type nodeImpl struct {
	cfg     Config
	priv    ed25519.PrivateKey
	id      NodeID
	hlc     *HLC
	store   *recordStore
	peers   *peerTable
	plum    *plumtreesEngine
	merkle  *merkleEngine
	content *contentTopicImpl

	// Subscribers indexed by topic, then by unique handle.
	subsMu sync.RWMutex
	subs   map[Topic]map[uint64]Subscriber
	subSeq atomic.Uint64

	// Lifecycle. lifeMu guards startCtx/startCancel handoff between
	// Start (writer) and Stop/engine goroutines (readers).
	lifeMu      sync.Mutex
	startCtx    context.Context
	startCancel context.CancelFunc
	started     atomic.Bool
	wired       atomic.Bool
	stopped     atomic.Bool
	paused      atomic.Bool
	wg          sync.WaitGroup

	// engines is stored last in Wire, after plum, merkle, gate and content
	// exist. Every publish, Broadcast and Request loads it first and returns
	// ErrNotWired while it is false: those fields are nil until Wire builds
	// them, and wired alone is set before they are.
	engines atomic.Bool

	// gate runs every inbound record through size/skew/binding/trust
	// checks before it can reach the store. Built in Wire from Config.
	gate *inboundGate

	// bcast is the budget Broadcast takes each body's length from (broadcast.go).
	bcast *broadcastBudget

	// Atomic role/partition
	role      atomic.Uint32 // Role
	partition atomic.Value  // string

	// Pause/Resume hooks
	onPaused  func()
	onResumed func()

	// Role/partition change hooks
	rolesMu           sync.Mutex
	onRoleChange      []func(prev, next Role)
	partitionMu       sync.Mutex
	onPartitionChange []func(prev, next string)

	// Transport — set on Start via Wire().
	tport Transport

	// reqs holds the request-response handlers, waiting requests and the
	// requests already taken (request.go).
	reqs requestState

	// beforeStartLock, when set, runs in Start after its first stopped check
	// and before it takes lifeMu, the window a concurrent Stop can land in;
	// TestStopInsideStartsWindowReturnsStart sets it, and it is nil otherwise.
	beforeStartLock func()
}

// New creates a Node. Returned Node is not started.
func New(cfg Config) (Node, error) {
	if cfg.PrivKey == nil || len(cfg.PrivKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidConfig
	}
	if cfg.TrustCheck == nil {
		return nil, ErrNoTrustCheck
	}
	if cfg.NodeID == "" {
		pub, _ := cfg.PrivKey.Public().(ed25519.PublicKey)
		cfg.NodeID = nodeIDFromPub(pub)
	}
	if cfg.MaxRecordBytes <= 0 {
		cfg.MaxRecordBytes = 16384
	}
	if cfg.BroadcastBytesPerSecond < 0 || cfg.BroadcastBurstBytes < 0 {
		return nil, ErrInvalidConfig
	}
	if cfg.BroadcastBytesPerSecond == 0 {
		cfg.BroadcastBytesPerSecond = DefaultBroadcastBytesPerSecond
	}
	if cfg.BroadcastBurstBytes == 0 {
		cfg.BroadcastBurstBytes = max(DefaultBroadcastBurstBytes, cfg.MaxRecordBytes)
	}
	if cfg.BroadcastBurstBytes < cfg.MaxRecordBytes {
		return nil, ErrInvalidConfig
	}
	if cfg.TreeDegree <= 0 {
		cfg.TreeDegree = 4
	}
	if cfg.NetworkPolicy == nil {
		policy, err := netpolicy.New(netpolicy.GradedTable(), cfg.NowFn)
		if err != nil {
			return nil, err
		}
		cfg.NetworkPolicy = policy
	}

	n := &nodeImpl{
		cfg:       cfg,
		priv:      cfg.PrivKey,
		id:        cfg.NodeID,
		hlc:       NewHLC(),
		store:     newRecordStore(),
		peers:     newPeerTable(cfg.PerPeerConfig),
		subs:      make(map[Topic]map[uint64]Subscriber),
		onPaused:  cfg.OnPaused,
		onResumed: cfg.OnResumed,
		bcast:     newBroadcastBudget(cfg.BroadcastBytesPerSecond, cfg.BroadcastBurstBytes, cfg.NowFn),
	}
	n.store.setCaps(cfg.MaxTopics, cfg.MaxRecordsPerTopic, cfg.MaxKeysPerNodePerTopic, cfg.MaxAttestationsPerTarget)
	if cfg.TopicMerge != nil {
		n.store.setMerge(cfg.TopicMerge)
	}
	if cfg.NowFn != nil {
		n.store.SetNowFn(cfg.NowFn)
	}
	n.partition.Store("")
	return n, nil
}

// Wire connects the Node to a Transport. Must be called before Start. The
// transport's OnReceive / OnPeerJoin / OnPeerLeave callbacks are installed
// during this call.
func Wire(n Node, t Transport) error {
	impl, ok := n.(*nodeImpl)
	if !ok {
		return ErrInvalidConfig
	}
	if impl.wired.Swap(true) {
		// Re-wiring silently discards plumtree/merkle/graft state and
		// leaves the previous transport's callbacks dangling — refuse.
		return ErrAlreadyWired
	}
	if impl.cfg.OnPeerDelivery != nil {
		t = deliveryTransport{Transport: t, report: impl.cfg.OnPeerDelivery}
	}
	impl.tport = t
	impl.gate = newInboundGate(impl.cfg)

	impl.plum = newPlumtrees(impl.id, impl.store, impl.peers, t, impl.hlc, impl.cfg.TreeDegree, impl.cfg.NowFn, impl.cfg.GraftDelay)
	impl.plum.SetInboundGate(impl.gate)
	impl.plum.SetMaxPendingIHaves(impl.cfg.MaxPendingIHaves)
	impl.plum.SetLiveness(impl.cfg.NetworkPolicy, impl.cfg.OnPeerLiveness)
	impl.plum.SetDelivery(impl.cfg.OnPeerDelivery)
	impl.merkle = newMerkle(impl.store, impl.peers, t, impl.cfg.NowFn, impl.cfg.MerkleProbeInterval)
	impl.merkle.SetInboundGate(impl.gate)
	impl.plum.SetMerkle(impl.merkle)
	impl.merkle.SetRumor(impl.plum.forwardRepaired)
	impl.plum.SetOnApplied(impl.recordAccepted)
	impl.plum.onBroadcast = func(r Record) { impl.deliverToSubs(cloneRecord(r)) }
	impl.merkle.SetOnApplied(impl.recordAccepted)
	impl.content = newContentTopic(impl)
	impl.plum.SetFetchHandlers(impl.content.handleFetchRequest, impl.content.handleFetchResponse)
	impl.plum.onRequest = impl.handleRequest
	impl.plum.onResponse = impl.handleResponse

	t.OnReceive(func(from NodeID, frame []byte) {
		if impl.stopped.Load() {
			return
		}
		_ = impl.plum.ReceiveFrame(from, frame)
		impl.dispatchToSubscribers(from)
	})
	t.OnPeerJoin(func(id NodeID) {
		impl.peers.Ensure(id)
	})
	t.OnPeerLeave(func(id NodeID) {
		impl.peers.Remove(id)
	})

	// Pre-populate the peer table with currently-known peers.
	for _, p := range t.Peers() {
		impl.peers.Ensure(p)
	}
	impl.engines.Store(true)
	return nil
}

// ---------- Node interface implementation ----------

func (n *nodeImpl) Start(ctx context.Context) error {
	if n.tport == nil {
		return ErrInvalidConfig
	}
	if n.stopped.Load() {
		return ErrStopped
	}
	if n.started.Swap(true) {
		// A second Start would spawn a duplicate ticker goroutine and
		// orphan the first invocation's cancel func — refuse.
		return ErrAlreadyStarted
	}
	if n.beforeStartLock != nil {
		n.beforeStartLock()
	}
	startCtx, startCancel := context.WithCancel(ctx)
	// The stopped check, the cancel Stop reads and the ticker's wg.Add share
	// lifeMu with Stop's read of that cancel: a Stop that takes lifeMu first is
	// seen here and Start returns, and a Start that takes it first has added to
	// wg before Stop's wg.Wait begins, as WaitGroup requires of an Add.
	n.lifeMu.Lock()
	if n.stopped.Load() {
		n.lifeMu.Unlock()
		startCancel()
		return ErrStopped
	}
	n.startCtx, n.startCancel = startCtx, startCancel
	if !n.cfg.DisableBackgroundTicker {
		// Background tick: drive Plumtrees graft timer, Merkle
		// anti-entropy probes, and TTL reaping.
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.runTickLoop(startCtx)
		}()
	}
	n.lifeMu.Unlock()

	<-startCtx.Done()
	return nil
}

// Tick drives the engine's periodic work. Exposed for the deterministic
// simulator. Production callers can ignore it — the background ticker
// calls it automatically.
func (n *nodeImpl) Tick(now time.Time) {
	if n.plum != nil {
		n.plum.Tick(now)
	}
	if n.merkle != nil {
		n.merkle.Tick()
	}
}

// ProbePeer triggers an immediate Merkle anti-entropy probe across every
// topic to the specified peer. The transport layer's session-join hook
// calls this so a newly-joined peer catches up in one round-trip per
// topic instead of waiting for the periodic Tick() loop to land on
// them. Silently no-ops when the engine isn't wired (pre-Start) or the
// peer is unknown — the underlying Transport.Send drops the frame.
func (n *nodeImpl) ProbePeer(peer NodeID) {
	if n.stopped.Load() {
		return
	}
	if n.merkle == nil {
		return
	}
	n.merkle.ProbePeer(peer)
}

func (n *nodeImpl) Stop() error {
	if !n.stopped.CompareAndSwap(false, true) {
		// Idempotent per the interface contract: a second Stop is a
		// no-op success, not an error.
		return nil
	}
	n.lifeMu.Lock()
	cancel := n.startCancel
	n.lifeMu.Unlock()
	if cancel != nil {
		cancel()
	}
	// Join the ticker goroutine so Stop returning means no engine work is
	// still in flight (Wire's OnReceive gate handles transport callbacks).
	n.wg.Wait()
	return nil
}

func (n *nodeImpl) SetRole(role Role) error {
	prev := Role(n.role.Swap(uint32(role)))
	if prev == role {
		return nil
	}
	// Tree-edge rebalance happens lazily: the next eager push picks fresh
	// edges via bestTreeEdges, which prefers anchor-role peers. Role-specific
	// republishers wire in through the OnRoleChange callback.
	n.rolesMu.Lock()
	for _, fn := range n.onRoleChange {
		fn(prev, role)
	}
	n.rolesMu.Unlock()
	return nil
}

func (n *nodeImpl) SetPartition(partitionID string) error {
	prevAny := n.partition.Swap(partitionID)
	prev, _ := prevAny.(string)
	if prev == partitionID {
		return nil
	}

	// Tombstone all pre-rebind records published by THIS node.
	// We do this only for our own records — peers tombstone theirs.
	store := n.store
	store.mu.RLock()
	// Every slot, not just the keyless one: under composite keys this node
	// may hold many records per topic, and a partition change must retire all
	// of them or the un-tombstoned ones keep gossiping under the old partition.
	mine := make([]Record, 0)
	for _, ts := range store.byTopic {
		for k, r := range ts.records {
			if k.NodeID == n.id {
				mine = append(mine, r)
			}
		}
	}
	store.mu.RUnlock()

	for _, r := range mine {
		tomb := Record{
			Topic:     r.Topic,
			NodeID:    n.id,
			Key:       r.Key,
			HLC:       n.hlc.Now(),
			Tombstone: true,
		}
		signRecord(&tomb, n.priv)
		// Apply locally, then Broadcast — NOT Publish. Publish gates the
		// send on its own store.Apply returning applied=true; with the
		// tombstone pre-applied here, that second Apply is a no-op
		// (identical HLC + deterministic Ed25519 sig), so Publish would
		// return before pushing and the partition-rebind tombstone would
		// NEVER reach the wire. PublishObserverTombstone broadcasts for
		// the same reason: its record must be sent whatever Apply answers.
		if applied, _ := n.store.Apply(tomb); applied {
			n.recordAccepted(tomb)
		}
		if n.plum != nil {
			n.plum.Broadcast(tomb)
		}
	}

	n.partitionMu.Lock()
	for _, fn := range n.onPartitionChange {
		fn(prev, partitionID)
	}
	n.partitionMu.Unlock()
	return nil
}

// OnRoleChange registers a callback invoked when SetRole succeeds. Used by
// agent integrations to (re)publish role-specific topics.
func (n *nodeImpl) OnRoleChange(fn func(prev, next Role)) {
	n.rolesMu.Lock()
	defer n.rolesMu.Unlock()
	n.onRoleChange = append(n.onRoleChange, fn)
}

// OnPartitionChange registers a callback invoked when SetPartition succeeds.
func (n *nodeImpl) OnPartitionChange(fn func(prev, next string)) {
	n.partitionMu.Lock()
	defer n.partitionMu.Unlock()
	n.onPartitionChange = append(n.onPartitionChange, fn)
}

// Role returns the current role.
// SelfRole satisfies the Node interface — returns the role this node
// has been configured to play, bypassing the RoleTable's PeerRecord
// gossip-echo dependency. Equivalent to Role() but exposed on the
// interface for callers that must do "am I an anchor" checks during
// the boot window before our own PeerRecord has round-tripped.
func (n *nodeImpl) SelfRole() Role {
	return Role(n.role.Load())
}

func (n *nodeImpl) Role() Role {
	return Role(n.role.Load())
}

// Get returns the current record for (topic, node). Production read API over
// the convergence store; delegates to the same store the gossip path applies to.
func (n *nodeImpl) Get(topic Topic, node NodeID) (Record, bool) {
	return n.store.Get(topic, node)
}

// GetKeyed returns one per-key slot of a node on a topic.
func (n *nodeImpl) GetKeyed(topic Topic, node NodeID, key string) (Record, bool) {
	return n.store.GetKeyed(topic, node, key)
}

// NodeRecords returns every live record a node holds on a topic, in
// canonical (NodeID, Key) order.
func (n *nodeImpl) NodeRecords(topic Topic, node NodeID) []Record {
	return n.store.NodeRecords(topic, node)
}

// TopicRecords returns a snapshot of every live record on a topic.
func (n *nodeImpl) TopicRecords(topic Topic) []Record {
	return n.store.TopicRecords(topic)
}

// Topics returns every topic the store currently holds records for.
func (n *nodeImpl) Topics() []Topic {
	return n.store.Topics()
}

// SetObserverQuorum tunes the K-of-N observer-tombstone gate.
func (n *nodeImpl) SetObserverQuorum(k int, w time.Duration) {
	n.store.SetObserverQuorum(k, w)
}

// Partition returns the current partition ID.
func (n *nodeImpl) Partition() string {
	v, _ := n.partition.Load().(string)
	return v
}

func (n *nodeImpl) Pause() error {
	if !n.paused.CompareAndSwap(false, true) {
		return nil
	}
	if n.plum != nil {
		n.plum.SetPaused(true)
	}
	if n.merkle != nil {
		n.merkle.SetPaused(true)
	}
	if n.onPaused != nil {
		n.onPaused()
	}
	return nil
}

func (n *nodeImpl) Resume() error {
	if !n.paused.CompareAndSwap(true, false) {
		return nil
	}
	if n.plum != nil {
		n.plum.SetPaused(false)
	}
	if n.merkle != nil {
		n.merkle.SetPaused(false)
	}
	if n.onResumed != nil {
		n.onResumed()
	}
	return nil
}

func (n *nodeImpl) PerPeerConfig(peerID NodeID) PerPeerConfig {
	return n.peers.Snapshot(peerID)
}

func (n *nodeImpl) ContentTopic() ContentTopic {
	return n.content
}

// ---------- internal ----------

func (n *nodeImpl) runTickLoop(ctx context.Context) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var lastReap time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case t := <-ticker.C:
			if n.plum != nil {
				n.plum.Tick(t)
			}
			// Drive Merkle anti-entropy from this ticker. Node.Tick,
			// which the deterministic simulator drives, and this loop
			// are merkleEngine.Tick's two callers, so without the call
			// here a node running on its background ticker would send
			// no periodic drift-recovery probe. merkleEngine.Tick
			// self-paces per topic via MerkleProbeInterval, so a 50ms
			// driver costs nothing between due probes.
			if n.merkle != nil {
				n.merkle.Tick()
			}
			if n.cfg.TopicTTL != nil && t.Sub(lastReap) >= 30*time.Second {
				lastReap = t
				n.store.reapExpired(t.UnixMilli(), n.cfg.TopicTTL)
			}
		}
	}
}
