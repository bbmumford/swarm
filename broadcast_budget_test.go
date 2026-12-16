// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"
)

// A publisher's broadcasts draw their bodies from the node's budget: what the
// burst holds is sent, the body past it is refused with ErrBroadcastBudget and
// reaches neither a subscriber nor the transport, and the budget refills at its
// rate on the node's clock.
func TestBroadcastRefusesABodyPastItsBudgetWithAnError(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(1_000_000, 0)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(Config{PrivKey: priv, TrustCheck: acceptAllRecords, NowFn: clock,
		MaxRecordBytes: 1024, BroadcastBurstBytes: 3 * 1024, BroadcastBytesPerSecond: 1024})
	if err != nil {
		t.Fatal(err)
	}
	tp := &onePeerTransport{peer: "b"}
	if err := Wire(n, tp); err != nil {
		t.Fatal(err)
	}
	col := newCollector()
	if _, err := n.Subscribe("t", col.sub); err != nil {
		t.Fatal(err)
	}
	b := n.(Broadcaster)
	body := make([]byte, 1024)
	for i := 0; i < 3; i++ {
		if err := b.Broadcast("t", body); err != nil {
			t.Fatalf("broadcast %d inside the burst: %v", i+1, err)
		}
	}
	delivered, sent := col.count(), tp.frames()
	if delivered != 3 || sent == 0 {
		t.Fatalf("inside the burst: %d delivered and %d frames sent, want 3 and some", delivered, sent)
	}
	if err := b.Broadcast("t", body); !errors.Is(err, ErrBroadcastBudget) {
		t.Fatalf("the body past the burst: %v, want ErrBroadcastBudget", err)
	}
	if col.count() != delivered || tp.frames() != sent {
		t.Fatalf("the refused body reached a subscriber or the transport: %d delivered, %d frames, want %d and %d", col.count(), tp.frames(), delivered, sent)
	}
	mu.Lock()
	now = now.Add(500 * time.Millisecond)
	mu.Unlock()
	if err := b.Broadcast("t", body); !errors.Is(err, ErrBroadcastBudget) {
		t.Fatalf("half a second refills half a body: %v, want ErrBroadcastBudget", err)
	}
	mu.Lock()
	now = now.Add(500 * time.Millisecond)
	mu.Unlock()
	if err := b.Broadcast("t", body); err != nil {
		t.Fatalf("a second refills one body: %v", err)
	}
	if col.count() != delivered+1 {
		t.Fatalf("%d delivered after the refill, want %d", col.count(), delivered+1)
	}
}

// New refuses a negative budget and a burst that could not hold a body of the
// size Broadcast accepts; zero takes the defaults, a burst never below a record.
func TestNewRefusesABroadcastBudgetThatCannotHoldARecord(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"negative rate":        {BroadcastBytesPerSecond: -1},
		"negative burst":       {BroadcastBurstBytes: -1},
		"burst below a record": {MaxRecordBytes: 2048, BroadcastBurstBytes: 2047},
	} {
		cfg.PrivKey, cfg.TrustCheck = priv, acceptAllRecords
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: New returned %v, want ErrInvalidConfig", name, err)
		}
	}
	for _, tc := range []struct {
		maxRecord int
		burst     float64
	}{{0, DefaultBroadcastBurstBytes}, {DefaultBroadcastBurstBytes + 1, DefaultBroadcastBurstBytes + 1}} {
		n, err := New(Config{PrivKey: priv, TrustCheck: acceptAllRecords, MaxRecordBytes: tc.maxRecord})
		if err != nil {
			t.Fatalf("zero budget with MaxRecordBytes %d: %v", tc.maxRecord, err)
		}
		bb := n.(*nodeImpl).bcast
		if bb.burst != tc.burst || bb.rate != DefaultBroadcastBytesPerSecond {
			t.Errorf("zero budget with MaxRecordBytes %d: burst %v rate %v, want %v and %v", tc.maxRecord, bb.burst, bb.rate, tc.burst, DefaultBroadcastBytesPerSecond)
		}
	}
}
