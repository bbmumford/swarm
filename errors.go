// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import "errors"

var (
	// ErrNotImplemented is returned by ContentTopic methods while the
	// chunked content layer is not yet wired in.
	ErrNotImplemented = errors.New("swarm: not implemented")

	// ErrInvalidConfig is returned by New() if Config is structurally invalid.
	ErrInvalidConfig = errors.New("swarm: invalid config")

	// ErrNoTrustCheck is returned by New for a Config whose TrustCheck is
	// nil: a node without one would store every proved node's records on
	// every topic.
	ErrNoTrustCheck = errors.New("swarm: Config.TrustCheck is required")

	// ErrNoHolders is returned by ContentTopic.Fetch when no peer claims
	// to hold the requested hash and broadcast lookup also returns empty.
	ErrNoHolders = errors.New("swarm: no holders for content hash")

	// ErrHashMismatch is returned when fetched bytes do not match the
	// requested SHA256 hash.
	ErrHashMismatch = errors.New("swarm: fetched content hash mismatch")

	// ErrTooLarge is returned when a single Record body exceeds Config.MaxRecordBytes.
	ErrTooLarge = errors.New("swarm: record body exceeds maximum size")

	// ErrPartitionNotSet is returned when an agent operation is attempted
	// before SetPartition has been called.
	ErrPartitionNotSet = errors.New("swarm: partition not set")

	// ErrPaused is returned by Publish-style calls while the engine is paused.
	ErrPaused = errors.New("swarm: engine paused")

	// ErrStopped is returned after Stop has been called.
	ErrStopped = errors.New("swarm: engine stopped")

	// ErrAlreadyStarted is returned by Start when the node is already
	// running. A second Start would spawn a duplicate ticker goroutine and
	// orphan the first one's cancel func.
	ErrAlreadyStarted = errors.New("swarm: already started")

	// ErrAlreadyWired is returned by Wire when the node already has a
	// transport. Re-wiring would silently discard plumtree/merkle state
	// and leave the old transport's callbacks dangling.
	ErrAlreadyWired = errors.New("swarm: already wired")

	// ErrBroadcastBudget is returned by Broadcast when its body is larger
	// than what is left of the node's broadcast budget
	// (Config.BroadcastBytesPerSecond, Config.BroadcastBurstBytes). The
	// broadcast is refused before it is signed, delivered or pushed, so the
	// caller may retry it later, drop it or report it.
	ErrBroadcastBudget = errors.New("swarm: broadcast budget spent")
)
