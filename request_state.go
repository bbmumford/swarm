// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"sync"
)

// requestState is a node's request-response bookkeeping.
type requestState struct {
	mu       sync.Mutex
	handlers map[Topic]*handlerEntry
	pending  map[uint64]*pendingRequest // by the request's HLC
	slots    chan struct{}
	seen     seenBroadcasts // (topic, requester, HLC) of requests already taken
	routes   reverseRoutes  // the neighbour each taken request came from
}

// reverseRoutes remembers, for the last maxSeenBroadcasts requests a node
// took, the neighbour each came from, so an answer to a requester the node
// cannot reach directly goes back along the path the request took.
type reverseRoutes struct {
	mu    sync.Mutex
	via   map[broadcastKey]NodeID
	order []broadcastKey
	next  int
}

func (r *reverseRoutes) put(k broadcastKey, from NodeID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.via == nil {
		r.via = make(map[broadcastKey]NodeID)
	}
	if _, ok := r.via[k]; ok {
		return
	}
	if len(r.order) < maxSeenBroadcasts {
		r.order = append(r.order, k)
	} else {
		delete(r.via, r.order[r.next])
		r.order[r.next] = k
		r.next = (r.next + 1) % maxSeenBroadcasts
	}
	r.via[k] = from
}

func (r *reverseRoutes) get(k broadcastKey) (NodeID, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.via[k]
	return v, ok
}

type handlerEntry struct{ h RequestHandler }

type pendingRequest struct {
	topic     Topic
	to        NodeID
	bound     int
	answered  map[NodeID]bool
	responses []Response
	done      chan struct{}
}

func (s *requestState) handler(topic Topic) RequestHandler {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.handlers[topic]; e != nil {
		return e.h
	}
	return nil
}

// slot takes a handler slot, or reports false at the cap.
func (s *requestState) slot() (release func(), ok bool) {
	s.mu.Lock()
	if s.slots == nil {
		s.slots = make(chan struct{}, maxConcurrentRequestHandlers)
	}
	slots := s.slots
	s.mu.Unlock()
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, true
	default:
		return nil, false
	}
}

// deliver adds an answer to its pending request: the request must still be
// waiting, on the answer's topic, from the addressee when it had one, from a
// responder not yet counted, and under the bound. The answer that meets the
// bound releases the requester.
func (s *requestState) deliver(requestHLC uint64, from NodeID, topic Topic, body []byte, errText string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pending[requestHLC]
	if p == nil || p.topic != topic || (p.to != "" && from != p.to) || p.answered[from] || len(p.responses) >= p.bound {
		return false
	}
	p.answered[from] = true
	p.responses = append(p.responses, Response{From: from, Body: body, Err: errText})
	if len(p.responses) == p.bound {
		close(p.done)
	}
	return true
}
