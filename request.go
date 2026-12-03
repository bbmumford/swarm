// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"time"

	pb "github.com/bbmumford/swarm/proto/pb"
)

var _ Requester = (*nodeImpl)(nil)

// Requester is the request-response surface a Node implements beside
// Broadcaster: a signed request goes to one node, or along the eager tree to
// every node it reaches; each node with a handler for the topic answers, and
// the requester gathers the answers until its deadline or until the response
// bound is met. An answer goes straight to the requester when the requester is
// one of the answering node's transport peers, and otherwise back along the
// path the request took, each hop verifying it before passing it on, because
// a Transport's Send reaches only a connected peer and may drop a frame to any
// other node without an error. No store keeps a request or an answer.
type Requester interface {
	// Request sends body as a request on topic and returns the answers that
	// arrived before ctx's deadline or before opts' bound was met, one per
	// responder. ctx must carry a deadline (ErrNoDeadline): it travels with
	// the request, and a node drops a request whose deadline has passed. The
	// error is ctx.Err() only when ctx is cancelled before its deadline.
	Request(ctx context.Context, topic Topic, body []byte, opts RequestOptions) ([]Response, error)

	// HandleRequests makes h this node's answer to every request on topic
	// that addresses it or reaches it on the tree. One handler per topic
	// (ErrHandlerExists); the returned function removes it.
	HandleRequests(topic Topic, h RequestHandler) (Unsubscribe, error)
}

// RequestOptions shapes one Request.
type RequestOptions struct {
	// To is the one node asked. The request goes to it point to point when
	// the transport reaches it, along the eager tree otherwise, and only its
	// answer is gathered. Empty asks every node the request reaches on the
	// eager tree.
	To NodeID

	// MaxResponses is the response bound: Request returns once this many
	// answers arrived, and drops any later one. Zero means 1 when To is set
	// and DefaultMaxResponses when it is not.
	MaxResponses int
}

// DefaultMaxResponses is the response bound of a tree request whose options
// set none.
const DefaultMaxResponses = 16

// MaxRequestErrorBytes bounds a responder's refusal text; a longer one is cut
// on the responder and refused on the requester.
const MaxRequestErrorBytes = 1024

// maxExchangeNodeIDBytes bounds the addressee and requester NodeIDs a request
// or answer carries. With MaxRequestErrorBytes it keeps the signed suffix
// shorter than the 0x5352 bytes a key-length reading of "SR" would need, so a
// request's or answer's signable bytes can never equal a keyed record's.
const maxExchangeNodeIDBytes = 256

// maxConcurrentRequestHandlers caps the handlers one node runs at once; a
// request arriving while the cap is reached is forwarded but not answered.
const maxConcurrentRequestHandlers = 64

// Request is what a RequestHandler receives.
type Request struct {
	Topic    Topic
	From     NodeID // the requester, proved by its signature
	To       NodeID // the addressee; empty for a tree request
	Body     []byte
	Deadline time.Time
}

// Response is one answer Request gathered.
type Response struct {
	From NodeID // the responder, proved by its signature
	Body []byte
	Err  string // the responder's refusal; empty on success, when Body is the answer
}

// RequestHandler answers one request. The context ends at the request's
// deadline. A returned error is sent to the requester as Response.Err.
type RequestHandler func(ctx context.Context, req Request) ([]byte, error)

var (
	// ErrNoDeadline is returned by Request for a context with no deadline.
	ErrNoDeadline = errors.New("swarm: a request needs a context deadline")
	// ErrRequestToSelf is returned by Request when To names this node.
	ErrRequestToSelf = errors.New("swarm: a request cannot address its own node")
	// ErrHandlerExists is returned by HandleRequests for a topic that already
	// has a handler.
	ErrHandlerExists = errors.New("swarm: the topic already has a request handler")
	// ErrNotWired is returned by Request before Wire has joined a transport.
	ErrNotWired = errors.New("swarm: node is not wired to a transport")
)

var (
	requestSuffix  = []byte("SREQ")
	responseSuffix = []byte("SRSP")
)

func appendU16Bytes(b, v []byte) []byte {
	b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
	return append(b, v...)
}

// requestSignable is the signature input of a request: the record's
// canonical bytes, "SREQ", the addressee and the deadline. The addressee and
// the deadline are signed so no relay can redirect a request or stretch its
// life, and the suffix keeps a request's signature from verifying as a stored
// record's or an answer's.
func requestSignable(r Record, to NodeID, deadlineMs int64) []byte {
	b := append(signableBytes(r), requestSuffix...)
	b = appendU16Bytes(b, []byte(to))
	return binary.BigEndian.AppendUint64(b, uint64(deadlineMs))
}

// responseSignable is the signature input of an answer: the record's
// canonical bytes, "SRSP", the requester, the request's HLC and the refusal
// text, so an answer binds to the one request it answers.
func responseSignable(r Record, requester NodeID, requestHLC uint64, errText string) []byte {
	b := append(signableBytes(r), responseSuffix...)
	b = appendU16Bytes(b, []byte(requester))
	b = binary.BigEndian.AppendUint64(b, requestHLC)
	return appendU16Bytes(b, []byte(errText))
}

// admitExchange reports whether a request's or answer's record may be acted
// on: it has the plain owner-record shape (no key, broadcast flag, tombstone
// or observer), its signature verifies over signable under the key it
// carries, and the inbound gate admits it (size, clock skew, NodeID bound to
// that key, TrustCheck).
func (n *nodeImpl) admitExchange(r Record, signable []byte) bool {
	if r.Key != "" || r.Broadcast || r.Tombstone || r.ObserverNodeID != "" || r.ObservedAtUnixMs != 0 {
		return false
	}
	if len(r.PubKey) != ed25519.PublicKeySize || len(r.Sig) != ed25519.SignatureSize {
		return false
	}
	if !ed25519.Verify(ed25519.PublicKey(r.PubKey), signable, r.Sig) {
		return false
	}
	return n.gate != nil && n.gate.Admit(r) == nil
}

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

// HandleRequests implements Requester.
func (n *nodeImpl) HandleRequests(topic Topic, h RequestHandler) (Unsubscribe, error) {
	if h == nil {
		return nil, ErrInvalidConfig
	}
	e := &handlerEntry{h: h}
	n.reqs.mu.Lock()
	defer n.reqs.mu.Unlock()
	if n.reqs.handlers[topic] != nil {
		return nil, ErrHandlerExists
	}
	if n.reqs.handlers == nil {
		n.reqs.handlers = make(map[Topic]*handlerEntry)
	}
	n.reqs.handlers[topic] = e
	return func() {
		n.reqs.mu.Lock()
		defer n.reqs.mu.Unlock()
		if n.reqs.handlers[topic] == e {
			delete(n.reqs.handlers, topic)
		}
	}, nil
}

// Request implements Requester.
func (n *nodeImpl) Request(ctx context.Context, topic Topic, body []byte, opts RequestOptions) ([]Response, error) {
	if n.stopped.Load() {
		return nil, ErrStopped
	}
	if !n.wired.Load() || n.plum == nil {
		return nil, ErrNotWired
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, ErrNoDeadline
	}
	if len(body) > n.cfg.MaxRecordBytes {
		return nil, ErrTooLarge
	}
	if opts.To == n.id {
		return nil, ErrRequestToSelf
	}
	if len(opts.To) > maxExchangeNodeIDBytes {
		return nil, ErrInvalidConfig
	}
	bound := opts.MaxResponses
	if bound <= 0 {
		bound = DefaultMaxResponses
		if opts.To != "" {
			bound = 1
		}
	}
	r := Record{Topic: topic, NodeID: n.id, HLC: n.hlc.Now(), Body: append([]byte(nil), body...)}
	if pub, ok := n.priv.Public().(ed25519.PublicKey); ok {
		r.PubKey = append([]byte(nil), pub...)
	}
	deadlineMs := deadline.UnixMilli()
	r.Sig = ed25519.Sign(n.priv, requestSignable(r, opts.To, deadlineMs))

	p := &pendingRequest{topic: topic, to: opts.To, bound: bound, answered: map[NodeID]bool{}, done: make(chan struct{})}
	n.reqs.mu.Lock()
	if n.reqs.pending == nil {
		n.reqs.pending = make(map[uint64]*pendingRequest)
	}
	n.reqs.pending[r.HLC] = p
	n.reqs.mu.Unlock()
	defer func() {
		n.reqs.mu.Lock()
		delete(n.reqs.pending, r.HLC)
		n.reqs.mu.Unlock()
	}()
	n.reqs.seen.add(broadcastKey{r.Topic, r.NodeID, r.HLC})

	req := &pb.TopicRequest{Record: recordToProto(r), To: []byte(opts.To), DeadlineUnixMs: deadlineMs, Ttl: n.plum.eagerTTL}
	if !n.sendDirect(opts.To, req) {
		n.pushRequest("", req)
	}

	select {
	case <-p.done:
	case <-ctx.Done():
	}
	n.reqs.mu.Lock()
	out := append([]Response(nil), p.responses...)
	n.reqs.mu.Unlock()
	if errors.Is(ctx.Err(), context.Canceled) {
		return out, ctx.Err()
	}
	return out, nil
}

// sendDirect sends req point to point when to is one of the transport's
// current peers and the send succeeds. A transport may drop a frame to a node
// it is not connected to without an error, so only a peer is sent to
// directly; every other addressee is reached along the tree.
func (n *nodeImpl) sendDirect(to NodeID, req *pb.TopicRequest) bool {
	if to == "" || !n.isPeer(to) {
		return false
	}
	frame, err := encodeFrame(&pb.Frame{Kind: &pb.Frame_Request{Request: req}})
	if err != nil {
		return false
	}
	return n.tport.Send(to, frame) == nil
}

// isPeer reports whether id is one of the transport's current peers.
func (n *nodeImpl) isPeer(id NodeID) bool {
	for _, p := range n.tport.Peers() {
		if p == id {
			return true
		}
	}
	return false
}

// sendAnswer sends an answer frame to the requester when it is one of the
// transport's current peers, and otherwise to via, the neighbour the request
// came from. Send reaches only a connected peer, so an answer to any other
// requester retraces the request's path, and each hop verifies it before
// relaying it (handleResponse).
func (n *nodeImpl) sendAnswer(requester, via NodeID, frame []byte) {
	if n.isPeer(requester) {
		_ = n.tport.Send(requester, frame)
		return
	}
	if via != "" {
		_ = n.tport.Send(via, frame)
	}
}

// pushRequest sends req to every eager tree edge but except.
func (n *nodeImpl) pushRequest(except NodeID, req *pb.TopicRequest) {
	frame, err := encodeFrame(&pb.Frame{Kind: &pb.Frame_Request{Request: req}})
	if err != nil {
		return
	}
	for _, edge := range n.plum.bestTreeEdges() {
		if edge != except {
			_ = n.tport.Send(edge, frame)
		}
	}
}

// handleRequest takes an inbound request: it is admitted (admitExchange over
// the request's signed suffix), taken once per (topic, requester, HLC), and
// dropped once its deadline has passed. This node answers when the request
// addresses it or is a tree request; it forwards a tree request along the
// tree with one hop fewer, and an addressed request it is not the addressee
// of straight to the addressee when that is a peer, along the tree otherwise.
func (n *nodeImpl) handleRequest(from NodeID, req *pb.TopicRequest) {
	if req.Record == nil || len(req.To) > maxExchangeNodeIDBytes {
		return
	}
	r := recordFromProto(req.Record)
	to := NodeID(req.To)
	if r.NodeID == n.id || !n.admitExchange(r, requestSignable(r, to, req.DeadlineUnixMs)) {
		return
	}
	deadline := time.UnixMilli(req.DeadlineUnixMs)
	if !time.Now().Before(deadline) {
		return
	}
	key := broadcastKey{r.Topic, r.NodeID, r.HLC}
	if !n.reqs.seen.add(key) {
		return
	}
	n.reqs.routes.put(key, from)
	n.hlc.Observe(r.HLC)
	if to == "" || to == n.id {
		n.answer(r, to, deadline, from)
	}
	if to == n.id {
		return
	}
	if to != from && n.sendDirect(to, req) {
		return
	}
	if req.Ttl > 1 {
		fwd := &pb.TopicRequest{Record: req.Record, To: req.To, DeadlineUnixMs: req.DeadlineUnixMs, Ttl: req.Ttl - 1}
		n.pushRequest(from, fwd)
	}
}

// answer runs the topic's handler for r, under the handler cap and r's
// deadline, and sends the signed answer to the requester (sendAnswer: direct
// when it is a peer, else back through via, the neighbour r came from).
func (n *nodeImpl) answer(r Record, to NodeID, deadline time.Time, via NodeID) {
	h := n.reqs.handler(r.Topic)
	if h == nil {
		return
	}
	release, ok := n.reqs.slot()
	if !ok {
		return
	}
	req := Request{Topic: r.Topic, From: r.NodeID, To: to, Body: append([]byte(nil), r.Body...), Deadline: deadline}
	go func() {
		defer release()
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()
		body, err := h(ctx, req)
		errText := ""
		if err != nil {
			body, errText = nil, err.Error()
		} else if len(body) > n.cfg.MaxRecordBytes {
			body, errText = nil, ErrTooLarge.Error()
		}
		if len(errText) > MaxRequestErrorBytes {
			errText = errText[:MaxRequestErrorBytes]
		}
		errText = strings.ToValidUTF8(errText, "")
		if n.stopped.Load() || ctx.Err() != nil {
			return
		}
		resp := Record{Topic: r.Topic, NodeID: n.id, HLC: n.hlc.Now(), Body: body}
		if pub, ok := n.priv.Public().(ed25519.PublicKey); ok {
			resp.PubKey = append([]byte(nil), pub...)
		}
		resp.Sig = ed25519.Sign(n.priv, responseSignable(resp, r.NodeID, r.HLC, errText))
		frame, err := encodeFrame(&pb.Frame{Kind: &pb.Frame_Response{Response: &pb.TopicResponse{
			Record: recordToProto(resp), Requester: []byte(r.NodeID), RequestHlc: r.HLC, Error: errText,
		}}})
		if err != nil {
			return
		}
		n.sendAnswer(r.NodeID, via, frame)
	}()
}

// handleResponse takes an inbound answer: it must carry a bounded requester
// and refusal text and be admitted over its signed suffix. An answer to this
// node must match a request still waiting (requestState.deliver). An answer to
// another node is relayed only along a request this node took, towards the
// neighbour that request came from (sendAnswer), never back to its sender.
func (n *nodeImpl) handleResponse(from NodeID, resp *pb.TopicResponse) {
	requester := NodeID(resp.Requester)
	if resp.Record == nil || requester == "" || len(requester) > maxExchangeNodeIDBytes || len(resp.Error) > MaxRequestErrorBytes {
		return
	}
	r := recordFromProto(resp.Record)
	if !n.admitExchange(r, responseSignable(r, requester, resp.RequestHlc, resp.Error)) {
		return
	}
	if requester == n.id {
		n.reqs.deliver(resp.RequestHlc, r.NodeID, r.Topic, append([]byte(nil), r.Body...), resp.Error)
		return
	}
	via, ok := n.reqs.routes.get(broadcastKey{r.Topic, requester, resp.RequestHlc})
	if !ok || via == from {
		return
	}
	frame, err := encodeFrame(&pb.Frame{Kind: &pb.Frame_Response{Response: resp}})
	if err != nil {
		return
	}
	n.sendAnswer(requester, via, frame)
}
