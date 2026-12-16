// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"sync"
	"time"
)

// maxSeenBroadcasts bounds seenBroadcasts.
const maxSeenBroadcasts = 2048

// The broadcast budget a Config leaves at zero: 10 MiB of bodies a second with
// a 10 MiB burst, the egress bound the in-process topic engine that Broadcast
// replaced applied to its publishes.
const (
	DefaultBroadcastBytesPerSecond = 10 << 20
	DefaultBroadcastBurstBytes     = 10 << 20
)

// broadcastBudget is the bucket Broadcast draws on: up to burst bytes, refilled
// at rate bytes a second on the node's clock, full at construction. A clock
// that reads earlier than the last take restarts the refill from that reading
// and adds nothing.
type broadcastBudget struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newBroadcastBudget(rate, burst int, now func() time.Time) *broadcastBudget {
	if now == nil {
		now = time.Now
	}
	return &broadcastBudget{rate: float64(rate), burst: float64(burst), tokens: float64(burst), last: now(), now: now}
}

// take spends n bytes and reports whether they were left; a refused take
// spends nothing.
func (b *broadcastBudget) take(n int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if d := now.Sub(b.last); d > 0 {
		b.tokens = min(b.burst, b.tokens+d.Seconds()*b.rate)
	}
	b.last = now
	if float64(n) > b.tokens {
		return false
	}
	b.tokens -= float64(n)
	return true
}

// broadcastKey names one broadcast: its origin's signed (topic, node, HLC).
type broadcastKey struct {
	topic Topic
	node  NodeID
	hlc   uint64
}

// seenBroadcasts is the bounded set of broadcasts a node has delivered: at
// most maxSeenBroadcasts keys, the oldest forgotten first. A copy that arrives
// after its key was forgotten is delivered again, so the bound sets how long
// duplicates are suppressed, never what is stored.
type seenBroadcasts struct {
	mu    sync.Mutex
	set   map[broadcastKey]struct{}
	order []broadcastKey
	next  int
}

// add records k and reports whether it was new.
func (s *seenBroadcasts) add(k broadcastKey) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.set == nil {
		s.set = make(map[broadcastKey]struct{})
	}
	if _, ok := s.set[k]; ok {
		return false
	}
	if len(s.order) < maxSeenBroadcasts {
		s.order = append(s.order, k)
	} else {
		delete(s.set, s.order[s.next])
		s.order[s.next] = k
		s.next = (s.next + 1) % maxSeenBroadcasts
	}
	s.set[k] = struct{}{}
	return true
}

// handleBroadcast takes a broadcast (Record.Broadcast) that has passed the
// signature and inbound checks: the first copy is handed to the Node's
// subscribers and forwarded to the other tree edges while ttl allows, and
// later copies are dropped. Nothing is stored or announced, and the sender is
// neither promoted nor pruned: a broadcast has no repair path, so it rides the
// tree that stored records shape, and pruning on its duplicates would cut
// edges those records rely on.
func (e *plumtreesEngine) handleBroadcast(from NodeID, r Record, ttl uint32) {
	if !e.broadcasts.add(broadcastKey{r.Topic, r.NodeID, r.HLC}) {
		return
	}
	if e.onBroadcast != nil {
		e.onBroadcast(r)
	}
	if ttl > 1 {
		e.pushBroadcast(from, r, ttl-1)
	}
}

// pushBroadcast sends r to every tree edge but except, promoting edges up to
// treeTarget first (bestTreeEdges) so that a node with no edges yet still
// forwards.
func (e *plumtreesEngine) pushBroadcast(except NodeID, r Record, ttl uint32) {
	frame, err := encodeFrame(frameEagerPush(r, ttl))
	if err != nil {
		return
	}
	for _, edge := range e.bestTreeEdges() {
		if edge != except {
			_ = e.tport.Send(edge, frame)
		}
	}
}

// Broadcast implements Broadcaster: a body the broadcast budget still covers is
// signed, marked seen so its echoes are dropped, delivered to this node's own
// subscribers and pushed to the tree edges with the full eager hop budget; one
// it does not cover is refused with ErrBroadcastBudget before any of that.
func (n *nodeImpl) Broadcast(topic Topic, body []byte) error {
	if n.stopped.Load() {
		return ErrStopped
	}
	if !n.engines.Load() {
		return ErrNotWired
	}
	if len(body) > n.cfg.MaxRecordBytes {
		return ErrTooLarge
	}
	if !n.bcast.take(len(body)) {
		return ErrBroadcastBudget
	}
	r := Record{
		Topic:     topic,
		NodeID:    n.id,
		HLC:       n.hlc.Now(),
		Body:      append([]byte(nil), body...),
		Broadcast: true,
	}
	signRecord(&r, n.priv)
	n.plum.broadcasts.add(broadcastKey{r.Topic, r.NodeID, r.HLC})
	n.deliverToSubs(cloneRecord(r))
	n.plum.pushBroadcast("", r, n.plum.eagerTTL)
	return nil
}
