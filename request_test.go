// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/bbmumford/swarm/proto/pb"
)

// echo answers with its own NodeID and counts the requests it served.
func echo(id NodeID, served *atomic.Int32) RequestHandler {
	return func(_ context.Context, req Request) ([]byte, error) {
		if served != nil {
			served.Add(1)
		}
		return append([]byte(string(id)+":"), req.Body...), nil
	}
}

func handle(t *testing.T, n *testNode, topic Topic, h RequestHandler) {
	t.Helper()
	if _, err := n.node.(Requester).HandleRequests(topic, h); err != nil {
		t.Fatal(err)
	}
}

func request(t *testing.T, n *testNode, d time.Duration, topic Topic, body string, opts RequestOptions) ([]Response, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	start := time.Now()
	got, err := n.node.(Requester).Request(ctx, topic, []byte(body), opts)
	if err != nil {
		t.Fatalf("Request: %v", err)
	}
	return got, time.Since(start)
}

// fullMesh starts n nodes that all reach each other.
func fullMesh(t *testing.T, n int) []*testNode {
	t.Helper()
	net := newMemNet()
	out := make([]*testNode, n)
	for i := range out {
		out[i] = startNode(t, net, Config{})
	}
	return out
}

// An addressed request crosses b to reach c, which is not a's neighbour; only
// c answers, though b handles the topic too, and Request returns on c's
// answer, long before the deadline.
func TestAddressedRequestReachesItsNodeAndOnlyItAnswers(t *testing.T) {
	_, a, b, c := lineOfThree(t)
	var bServed atomic.Int32
	handle(t, b, "store.challenge", echo(b.id, &bServed))
	handle(t, c, "store.challenge", echo(c.id, nil))
	got, took := request(t, a, 5*time.Second, "store.challenge", "q", RequestOptions{To: c.id})
	if len(got) != 1 || got[0].From != c.id || string(got[0].Body) != string(c.id)+":q" || got[0].Err != "" {
		t.Fatalf("answers %+v, want one from c", got)
	}
	if took > 4*time.Second {
		t.Fatalf("Request took %v: it waited for the deadline after the bound of 1 was met", took)
	}
	if bServed.Load() != 0 {
		t.Fatalf("b answered %d requests addressed to c", bServed.Load())
	}
}

// A tree request is answered by every node holding a handler, and Request
// returns as soon as the bound is met, with one answer per responder.
func TestTreeRequestGathersDistinctAnswersToTheBound(t *testing.T) {
	ns := fullMesh(t, 4)
	for _, n := range ns[1:] {
		handle(t, n, "price.quote", echo(n.id, nil))
	}
	got, took := request(t, ns[0], 5*time.Second, "price.quote", "x", RequestOptions{MaxResponses: 2})
	if len(got) != 2 || got[0].From == got[1].From {
		t.Fatalf("answers %+v, want two from distinct nodes", got)
	}
	if took > 4*time.Second {
		t.Fatalf("Request took %v with its bound met", took)
	}
	got, _ = request(t, ns[0], 5*time.Second, "price.quote", "x", RequestOptions{MaxResponses: 3})
	seen := map[NodeID]bool{}
	for _, r := range got {
		seen[r.From] = true
	}
	if len(got) != 3 || len(seen) != 3 {
		t.Fatalf("answers %+v, want three, one per responder", got)
	}
}

// At its deadline Request returns the answers that arrived, with no error; a
// handler still running at the deadline sends nothing.
func TestRequestReturnsAtItsDeadlineWithTheAnswersThatCame(t *testing.T) {
	ns := fullMesh(t, 3)
	handle(t, ns[1], "slow", echo(ns[1].id, nil))
	handle(t, ns[2], "slow", func(ctx context.Context, _ Request) ([]byte, error) {
		<-ctx.Done()
		return []byte("late"), nil
	})
	got, took := request(t, ns[0], 400*time.Millisecond, "slow", "x", RequestOptions{MaxResponses: 5})
	if len(got) != 1 || got[0].From != ns[1].id {
		t.Fatalf("answers %+v, want only the fast one", got)
	}
	if took < 350*time.Millisecond {
		t.Fatalf("Request returned after %v, before its deadline, with the bound unmet", took)
	}
}

// A handler's error reaches the requester as the answer's Err, with no body.
func TestHandlerErrorIsTheAnswersErr(t *testing.T) {
	ns := fullMesh(t, 2)
	handle(t, ns[1], "q", func(context.Context, Request) ([]byte, error) { return []byte("x"), errors.New("no such piece") })
	got, _ := request(t, ns[0], 5*time.Second, "q", "x", RequestOptions{To: ns[1].id})
	if len(got) != 1 || got[0].Err != "no such piece" || got[0].Body != nil {
		t.Fatalf("answers %+v, want one carrying the handler's error", got)
	}
}

// Request refuses a context with no deadline and a request to its own node.
func TestRequestRefusesNoDeadlineAndSelf(t *testing.T) {
	ns := fullMesh(t, 1)
	rq := ns[0].node.(Requester)
	if _, err := rq.Request(context.Background(), "q", nil, RequestOptions{}); !errors.Is(err, ErrNoDeadline) {
		t.Fatalf("no deadline: err = %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := rq.Request(ctx, "q", nil, RequestOptions{To: ns[0].id}); !errors.Is(err, ErrRequestToSelf) {
		t.Fatalf("to self: err = %v", err)
	}
}

// A responder whose TrustCheck refuses the requester does not answer, and a
// requester whose TrustCheck refuses the responder drops its answer.
func TestTrustCheckGatesRequestsAndAnswers(t *testing.T) {
	net := newMemNet()
	a := startNode(t, net, Config{})
	var refuse atomic.Value
	refuse.Store(NodeID(""))
	gate := func(r Record) error {
		if r.NodeID == refuse.Load().(NodeID) {
			return errors.New("refused")
		}
		return nil
	}
	b := startNode(t, net, Config{TrustCheck: gate})
	var served atomic.Int32
	handle(t, b, "q", echo(b.id, &served))
	refuse.Store(a.id)
	if got, _ := request(t, a, 300*time.Millisecond, "q", "x", RequestOptions{To: b.id}); len(got) != 0 || served.Load() != 0 {
		t.Fatalf("b answered %d times (%+v) to a refused requester", served.Load(), got)
	}
	refuse.Store(NodeID(""))
	// a2 refuses b's answers.
	var aRefuse atomic.Bool
	a2 := startNode(t, net, Config{TrustCheck: func(r Record) error {
		if aRefuse.Load() && r.NodeID == b.id {
			return errors.New("refused")
		}
		return nil
	}})
	aRefuse.Store(true)
	if got, _ := request(t, a2, 300*time.Millisecond, "q", "x", RequestOptions{To: b.id}); len(got) != 0 {
		t.Fatalf("a2 kept %+v from a refused responder", got)
	}
	if served.Load() == 0 {
		t.Fatal("b never served a2's request, so the requester-side refusal was not exercised")
	}
}

// signedRequest builds a request frame from n as Request does.
func signedRequest(n *testNode, topic Topic, to NodeID, deadline time.Time) *pb.TopicRequest {
	r := Record{Topic: topic, NodeID: n.id, HLC: n.impl.hlc.Now(), Body: []byte("b")}
	r.PubKey = append([]byte(nil), n.priv.Public().(ed25519.PublicKey)...)
	r.Sig = ed25519.Sign(n.priv, requestSignable(r, to, deadline.UnixMilli()))
	return &pb.TopicRequest{Record: recordToProto(r), To: []byte(to), DeadlineUnixMs: deadline.UnixMilli(), Ttl: 4}
}

// The request's suffix is signed: changing the addressee or the deadline in
// transit fails the signature, and a request's signature never verifies as a
// stored record's or as an answer's.
func TestRequestSignatureCoversAddresseeAndDeadlineAndIsDomainSeparated(t *testing.T) {
	ns := fullMesh(t, 2)
	a, b := ns[0], ns[1]
	dl := time.Now().Add(time.Minute)
	req := signedRequest(a, "q", b.id, dl)
	r := recordFromProto(req.Record)
	if !b.impl.admitExchange(r, requestSignable(r, b.id, dl.UnixMilli())) {
		t.Fatal("an intact request was refused")
	}
	if b.impl.admitExchange(r, requestSignable(r, "", dl.UnixMilli())) {
		t.Fatal("a request re-addressed to the whole tree was admitted")
	}
	if b.impl.admitExchange(r, requestSignable(r, b.id, dl.Add(time.Hour).UnixMilli())) {
		t.Fatal("a request with a stretched deadline was admitted")
	}
	if verifyRecord(r, ed25519.PublicKey(r.PubKey)) {
		t.Fatal("a request's signature verified as a stored record's")
	}
	if b.impl.admitExchange(r, responseSignable(r, b.id, r.HLC, "")) {
		t.Fatal("a request's signature verified as an answer's")
	}
	keyed := r
	keyed.Key = "k"
	keyed.Sig = ed25519.Sign(a.priv, requestSignable(keyed, b.id, dl.UnixMilli()))
	if b.impl.admitExchange(keyed, requestSignable(keyed, b.id, dl.UnixMilli())) {
		t.Fatal("a keyed record, signed as a request, was admitted as one")
	}
}

// One request frame delivered twice is answered once; a request whose
// deadline has passed is not answered at all.
func TestDuplicateRequestAnsweredOnceAndExpiredNever(t *testing.T) {
	ns := fullMesh(t, 2)
	a, b := ns[0], ns[1]
	var served atomic.Int32
	handle(t, b, "q", echo(b.id, &served))
	req := signedRequest(a, "q", b.id, time.Now().Add(time.Minute))
	b.impl.handleRequest(a.id, req)
	b.impl.handleRequest(a.id, req)
	b.impl.handleRequest(a.id, signedRequest(a, "q", b.id, time.Now().Add(-time.Second)))
	time.Sleep(200 * time.Millisecond)
	if got := served.Load(); got != 1 {
		t.Fatalf("handler ran %d times, want 1", got)
	}
}

// deliver keeps only an answer to a waiting request, on its topic, from its
// addressee when it has one, from a responder not yet counted, under the
// bound; the answer meeting the bound releases the requester.
func TestDeliverKeepsOnlyAnswersTheRequestCanTake(t *testing.T) {
	var s requestState
	p := &pendingRequest{topic: "q", to: "c", bound: 1, answered: map[NodeID]bool{}, done: make(chan struct{})}
	s.pending = map[uint64]*pendingRequest{7: p}
	if s.deliver(8, "c", "q", nil, "") {
		t.Fatal("an answer to no waiting request was kept")
	}
	if s.deliver(7, "c", "other", nil, "") {
		t.Fatal("an answer on another topic was kept")
	}
	if s.deliver(7, "b", "q", nil, "") {
		t.Fatal("an answer from a node not asked was kept")
	}
	if !s.deliver(7, "c", "q", []byte("x"), "") {
		t.Fatal("the addressee's answer was dropped")
	}
	select {
	case <-p.done:
	default:
		t.Fatal("the answer meeting the bound did not release the requester")
	}
	p2 := &pendingRequest{topic: "q", bound: 2, answered: map[NodeID]bool{}, done: make(chan struct{})}
	s.pending[9] = p2
	if !s.deliver(9, "b", "q", nil, "") || s.deliver(9, "b", "q", nil, "") {
		t.Fatal("a responder was counted twice")
	}
	if !s.deliver(9, "c", "q", nil, "") || s.deliver(9, "d", "q", nil, "") {
		t.Fatal("an answer past the bound was kept")
	}
}

// An answer must name this node as requester and carry the HLC and refusal
// text it was signed over; a re-addressed, re-numbered or re-worded answer is
// dropped.
func TestAnswerBindsToItsRequest(t *testing.T) {
	ns := fullMesh(t, 2)
	a, b := ns[0], ns[1]
	p := &pendingRequest{topic: "q", bound: 4, answered: map[NodeID]bool{}, done: make(chan struct{})}
	a.impl.reqs.mu.Lock()
	a.impl.reqs.pending = map[uint64]*pendingRequest{42: p}
	a.impl.reqs.mu.Unlock()
	answer := func(signedFor, sentFor NodeID, signedHLC, sentHLC uint64, sentErr string) *pb.TopicResponse {
		r := Record{Topic: "q", NodeID: b.id, HLC: b.impl.hlc.Now(), Body: []byte("ans")}
		r.PubKey = append([]byte(nil), b.priv.Public().(ed25519.PublicKey)...)
		r.Sig = ed25519.Sign(b.priv, responseSignable(r, signedFor, signedHLC, ""))
		return &pb.TopicResponse{Record: recordToProto(r), Requester: []byte(sentFor), RequestHlc: sentHLC, Error: sentErr}
	}
	a.impl.handleResponse(b.id, answer(b.id, a.id, 42, 42, ""))
	a.impl.handleResponse(b.id, answer(a.id, a.id, 41, 42, ""))
	a.impl.handleResponse(b.id, answer(a.id, a.id, 42, 42, "refused"))
	if len(p.responses) != 0 {
		t.Fatalf("kept %+v: an answer signed for another requester, another request or no refusal", p.responses)
	}
	a.impl.handleResponse(b.id, answer(a.id, a.id, 42, 42, ""))
	if len(p.responses) != 1 || !bytes.Equal(p.responses[0].Body, []byte("ans")) {
		t.Fatalf("responses %+v, want the bound answer", p.responses)
	}
}

// One handler per topic; its removal leaves a later handler in place.
func TestHandleRequestsOnePerTopic(t *testing.T) {
	ns := fullMesh(t, 1)
	rq := ns[0].node.(Requester)
	un, err := rq.HandleRequests("q", echo("x", nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rq.HandleRequests("q", echo("y", nil)); !errors.Is(err, ErrHandlerExists) {
		t.Fatalf("second handler: err = %v", err)
	}
	un()
	if _, err := rq.HandleRequests("q", echo("z", nil)); err != nil {
		t.Fatalf("after removal: %v", err)
	}
	un()
	if ns[0].impl.reqs.handler("q") == nil {
		t.Fatal("a stale removal took the later handler away")
	}
}

// spyPort is a bare transport on a memNet, with no node behind it, that keeps
// the request and answer frames sent to it, so a test sees what a node
// forwards or relays and to which neighbour.
type spyPort struct {
	id    NodeID
	reqs  chan *pb.TopicRequest
	resps chan *pb.TopicResponse
}

func attachSpy(net *memNet, id NodeID) *spyPort {
	s := &spyPort{id: id, reqs: make(chan *pb.TopicRequest, 16), resps: make(chan *pb.TopicResponse, 16)}
	net.attach(id).OnReceive(func(_ NodeID, b []byte) {
		f, err := decodeFrame(b)
		if err != nil {
			return
		}
		switch k := f.Kind.(type) {
		case *pb.Frame_Request:
			select {
			case s.reqs <- k.Request:
			default:
			}
		case *pb.Frame_Response:
			select {
			case s.resps <- k.Response:
			default:
			}
		}
	})
	return s
}

// nextRequest returns the next request frame the spy received within d, or nil.
func (s *spyPort) nextRequest(d time.Duration) *pb.TopicRequest {
	select {
	case r := <-s.reqs:
		return r
	case <-time.After(d):
		return nil
	}
}

// nextResponse returns the next answer frame the spy received within d, or nil.
func (s *spyPort) nextResponse(d time.Duration) *pb.TopicResponse {
	select {
	case r := <-s.resps:
		return r
	case <-time.After(d):
		return nil
	}
}

// signedAnswer builds n's answer frame to requester's request requestHLC as
// answer does.
func signedAnswer(n *testNode, topic Topic, requester NodeID, requestHLC uint64) *pb.TopicResponse {
	r := Record{Topic: topic, NodeID: n.id, HLC: n.impl.hlc.Now(), Body: []byte("ans")}
	r.PubKey = append([]byte(nil), n.priv.Public().(ed25519.PublicKey)...)
	r.Sig = ed25519.Sign(n.priv, responseSignable(r, requester, requestHLC, ""))
	return &pb.TopicResponse{Record: recordToProto(r), Requester: []byte(requester), RequestHlc: requestHLC}
}

// quiet is how long a test waits to see that a frame was not sent.
const quiet = 200 * time.Millisecond

// b carried a's request from neighbour v, and a is not b's peer: c's answer
// goes back to v only once b has verified it. A forged answer, and the true
// answer arriving from v itself, are not relayed.
func TestRelayReturnsAnAnswerAlongTheRequestsPathOnlyWhenItVerifies(t *testing.T) {
	a := startNode(t, newMemNet(), Config{}) // the requester, outside b's net
	c := startNode(t, newMemNet(), Config{}) // the responder; its answers are handed to b
	net := newMemNet()
	b := startNode(t, net, Config{})
	v := attachSpy(net, "neighbour-v")
	req := signedRequest(a, "q", c.id, time.Now().Add(time.Minute))
	b.impl.handleRequest(v.id, req)
	hlc := req.Record.Hlc

	forged := signedAnswer(c, "q", a.id, hlc)
	forged.Record.Body = []byte("changed in transit")
	b.impl.handleResponse(c.id, forged)
	if got := v.nextResponse(quiet); got != nil {
		t.Fatalf("relayed a forged answer: %+v", got)
	}
	b.impl.handleResponse(v.id, signedAnswer(c, "q", a.id, hlc))
	if got := v.nextResponse(quiet); got != nil {
		t.Fatalf("sent an answer back to the neighbour it came from: %+v", got)
	}
	b.impl.handleResponse(c.id, signedAnswer(c, "q", a.id, hlc))
	got := v.nextResponse(2 * time.Second)
	if got == nil {
		t.Fatal("the verified answer was not relayed towards the request's path")
	}
	if NodeID(got.Requester) != a.id || got.RequestHlc != hlc || NodeID(got.Record.NodeId) != c.id {
		t.Fatalf("relayed %+v, want c's answer to a's request", got)
	}
}

// When the requester is one of b's peers, b sends it the answer straight,
// not along the request's path; an answer to a request b never carried is
// relayed nowhere, even with the requester in reach.
func TestRelaySendsAnAnswerStraightToAPeerRequester(t *testing.T) {
	a := startNode(t, newMemNet(), Config{})
	c := startNode(t, newMemNet(), Config{})
	net := newMemNet()
	b := startNode(t, net, Config{})
	v := attachSpy(net, "neighbour-v")
	ap := attachSpy(net, a.id) // a's NodeID on b's net, so b counts the requester as a peer
	req := signedRequest(a, "q", c.id, time.Now().Add(time.Minute))
	b.impl.handleRequest(v.id, req)
	hlc := req.Record.Hlc

	b.impl.handleResponse(c.id, signedAnswer(c, "q", a.id, hlc+1))
	if got := ap.nextResponse(quiet); got != nil {
		t.Fatalf("relayed an answer to a request b never carried: %+v", got)
	}
	b.impl.handleResponse(c.id, signedAnswer(c, "q", a.id, hlc))
	if got := ap.nextResponse(2 * time.Second); got == nil || got.RequestHlc != hlc {
		t.Fatalf("the peer requester got %+v, want c's answer sent straight to it", got)
	}
	if got := v.nextResponse(quiet); got != nil {
		t.Fatalf("the answer also went along the request's path: %+v", got)
	}
}

// A tree request goes on along the tree with one hop fewer and never back to
// the neighbour it came from; one arriving with its last hop is not forwarded.
func TestTreeRequestForwardsWithOneHopFewerAndStopsAtTheLast(t *testing.T) {
	a := startNode(t, newMemNet(), Config{})
	net := newMemNet()
	b := startNode(t, net, Config{})
	v := attachSpy(net, "neighbour-v")
	w := attachSpy(net, "neighbour-w")
	req := signedRequest(a, "q", "", time.Now().Add(time.Minute))
	req.Ttl = 3
	b.impl.handleRequest(v.id, req)
	if got := w.nextRequest(2 * time.Second); got == nil || got.Ttl != 2 {
		t.Fatalf("w got %+v, want the request with ttl 2", got)
	}
	if got := v.nextRequest(quiet); got != nil {
		t.Fatalf("the request went back to the neighbour it came from: %+v", got)
	}
	last := signedRequest(a, "q", "", time.Now().Add(time.Minute))
	last.Ttl = 1
	b.impl.handleRequest(v.id, last)
	if got := w.nextRequest(quiet); got != nil {
		t.Fatalf("a request on its last hop was forwarded: %+v", got)
	}
}
