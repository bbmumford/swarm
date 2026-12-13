// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"
)

// unwiredNode is a node New built and Wire never joined to a transport.
func unwiredNode(t *testing.T) Node {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	n, err := New(Config{
		NodeID:                  "unwired",
		PrivKey:                 priv,
		DisableBackgroundTicker: true,
		TrustCheck:              acceptAllRecords,
	})
	if err != nil {
		t.Fatalf("new node: %v", err)
	}
	t.Cleanup(func() { _ = n.Stop() })
	return n
}

// recovered runs call and returns a panic as an error, so a nil dereference
// reads as a wrong result in the assertion instead of ending the test binary.
func recovered(call func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panicked: %v", r)
		}
	}()
	return call()
}

// sends is every Node operation that hands a record to the wired engines.
func sends(ctx context.Context, n Node, topic Topic) []struct {
	name string
	call func() error
} {
	return []struct {
		name string
		call func() error
	}{
		{"Publish", func() error { return n.Publish(topic, []byte("body")) }},
		{"PublishKeyed", func() error { return n.PublishKeyed(topic, "key", []byte("body")) }},
		{"PublishTombstone", func() error { return n.PublishTombstone(topic) }},
		{"PublishKeyedTombstone", func() error { return n.PublishKeyedTombstone(topic, "key") }},
		{"PublishObserverTombstone", func() error { return n.PublishObserverTombstone(topic, "another-node") }},
		{"Broadcast", func() error { return n.(Broadcaster).Broadcast(topic, []byte("body")) }},
		{"Request", func() error {
			_, err := n.(Requester).Request(ctx, topic, []byte("body"), RequestOptions{})
			return err
		}},
	}
}

func TestAnUnwiredNodeRefusesEveryPublishWithErrNotWired(t *testing.T) {
	n := unwiredNode(t)
	const topic Topic = "unwired.topic"
	var delivered int
	if _, err := n.Subscribe(topic, func(Record) error { delivered++; return nil }); err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, s := range sends(ctx, n, topic) {
		if err := recovered(s.call); !errors.Is(err, ErrNotWired) {
			t.Errorf("%s on an unwired node returned %v, want ErrNotWired", s.name, err)
		}
	}
	if delivered != 0 {
		t.Errorf("the refused publishes reached %d local deliveries, want 0", delivered)
	}
	if got := len(n.TopicRecords(topic)); got != 0 {
		t.Errorf("the refused publishes left %d records in the store, want 0", got)
	}
}

func TestAWiredNodePublishesBroadcastsAndRequests(t *testing.T) {
	n := mustNode(t, "wired")
	const topic Topic = "wired.topic"
	for _, s := range sends(context.Background(), n, topic) {
		err := recovered(s.call)
		if s.name == "Request" {
			// A context with no deadline is the first refusal after the
			// wiring check, so ErrNoDeadline shows Request passed it.
			if !errors.Is(err, ErrNoDeadline) {
				t.Errorf("Request on a wired node returned %v, want ErrNoDeadline", err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s on a wired node returned %v, want nil", s.name, err)
		}
	}
}
