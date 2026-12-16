// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

// deliveryLog records each outcome an OnPeerDelivery hook is told, in order.
type deliveryLog struct {
	mu  sync.Mutex
	got []string
}

func (l *deliveryLog) hook(id NodeID, delivered bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if delivered {
		l.got = append(l.got, string(id)+" delivered")
	} else {
		l.got = append(l.got, string(id)+" lost")
	}
}

func (l *deliveryLog) read() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.got...)
}

// onePeerTransport lists one peer and records every frame sent, as
// keepaliveTransport does; with refuse set it refuses every frame to that peer.
type onePeerTransport struct {
	keepaliveTransport
	peer   NodeID
	refuse bool
}

var errFrameRefused = errors.New("frame refused")

func (t *onePeerTransport) Peers() []NodeID { return []NodeID{t.peer} }

func (t *onePeerTransport) Send(to NodeID, frame []byte) error {
	if t.refuse && to == t.peer {
		return errFrameRefused
	}
	return t.keepaliveTransport.Send(to, frame)
}

// frames counts the frames the transport took.
func (t *onePeerTransport) frames() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sent)
}

// An answered probe is a delivery and a probe the next keepalive finds
// unanswered is a loss, each told once for its own peer.
func TestEachKeepaliveAnswerAndMissIsToldForItsPeer(t *testing.T) {
	f := newLiveFixture(t, nil, "a", "b")
	var log deliveryLog
	f.e.SetDelivery(log.hook)
	f.e.peers.SetTreeEdge("a", true)
	f.e.peers.SetTreeEdge("b", true)
	f.tickAfter(0)
	f.answer("a", f.probe("a"), 50*time.Millisecond)
	f.probe("b")
	if got, want := log.read(), []string{"a delivered"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after a's answer the hook heard %v, want %v", got, want)
	}
	f.tickAfter(15 * time.Second)
	if got, want := log.read(), []string{"a delivered", "b lost"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after b's probe went unanswered the hook heard %v, want %v", got, want)
	}
}

// A frame the transport refuses for a peer is told as a loss to that peer,
// whichever engine sent it: here the eager push of a broadcast.
func TestAFrameTheTransportRefusesIsToldAsALoss(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var log deliveryLog
	n, err := New(Config{PrivKey: priv, TrustCheck: acceptAllRecords, OnPeerDelivery: log.hook})
	if err != nil {
		t.Fatal(err)
	}
	tp := &onePeerTransport{peer: "b", refuse: true}
	if err := Wire(n, tp); err != nil {
		t.Fatal(err)
	}
	if err := n.(Broadcaster).Broadcast("t", []byte("x")); err != nil {
		t.Fatalf("Broadcast: %v", err)
	}
	if got, want := log.read(), []string{"b lost"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("after a refused push the hook heard %v, want %v", got, want)
	}
	tp.refuse = false
	if err := n.(Broadcaster).Broadcast("t", []byte("y")); err != nil {
		t.Fatalf("Broadcast: %v", err)
	}
	if tp.frames() == 0 {
		t.Fatal("the transport took no frame once it stopped refusing")
	}
	if got, want := log.read(), []string{"b lost"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("a queued frame was told as an outcome: the hook heard %v, want %v", got, want)
	}
}
