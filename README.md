# swarm

swarm spreads small signed records across a mesh of nodes and keeps every
node's copy converging. A node publishes a record on a topic; swarm pushes it
along a spanning tree of peers (Plumtrees: eager push on tree edges, lazy
`IHAVE` announcements elsewhere, `GRAFT` and `PRUNE` to repair the tree), stores
it in a per-topic delta-state CRDT, and runs Merkle anti-entropy so that nodes
which missed a message catch up.

swarm does not open connections. The caller supplies a `Transport` (send to a
peer, broadcast, the current peers, and callbacks for received messages and for
peers joining and leaving) and joins it to a node with `Wire`.

What a node stores and how copies converge:

- **Records.** A `Record` carries its topic, the publishing NodeID, an optional
  `Key`, a hybrid logical clock stamp, a body (16 KB at most by default), a
  tombstone flag, the publisher's Ed25519 public key and its signature over a
  fixed byte layout of all of those. Each topic holds one slot per
  (NodeID, Key); a node that never sets `Key` holds one slot per topic.
- **Merge.** A slot keeps the record with the highest clock stamp, ties broken
  by the signature bytes, so any two stores merge to the same result in either
  order. Tombstones override live records. `TopicMerge` gives a stateful topic
  its own rule for which of a slot's signed records wins (a strict order every
  node runs alike), for state whose newest value is not the latest stamp.
- **Broadcast.** `Broadcast` (the `Broadcaster` the node implements) sends a
  signed message that each subscriber receives once and no store keeps: it
  rides the eager tree with a hop budget, duplicates are dropped, and a node
  away while it travels never sees it.
- **Requests.** `Request` (the `Requester` the node implements) sends a signed
  request on a topic to one node, or along the eager tree to every node it
  reaches; each node whose `HandleRequests` handler serves the topic answers
  with a signed reply that goes to the requester directly when it is a peer and
  otherwise back along the path the request took, each hop verifying it before
  passing it on (a transport delivers only to connected peers). The requester
  gathers one answer per responder until its context deadline or the response
  bound (`RequestOptions.MaxResponses`). The addressee and the deadline are
  signed with the request, and an answer is signed with the request it answers,
  so neither can be redirected; both pass the same inbound checks as records.
- **Observer tombstones.** Other nodes can attest that a node has gone silent.
  When enough distinct observers attest within a window
  (`SetObserverQuorum`), each store tombstones every slot that node holds on the
  topic. `SetObserverRoleCheck` decides which observers count.
- **Inbound checks.** A node's NodeID is the aether NodeID of its Ed25519 key.
  Every inbound record must be signed by the key it carries, and its NodeID
  (an observer attestation's `ObserverNodeID`) must be that key's NodeID.
  `TrustCheck` is required (`New` returns `ErrNoTrustCheck` without it): it
  runs on every proved record before the record can change the store, and
  decides partition, topic and role admission. Observer attestations are
  admitted only once `SetObserverRoleCheck` sets a gate. Stamps more than
  `MaxClockSkew` (default 10 minutes) ahead of the local clock are refused, and
  the store refuses new topics, slots and per-node keys past `MaxTopics`,
  `MaxRecordsPerTopic` and `MaxKeysPerNodePerTopic` rather than evicting.
- **Tree.** Eager push follows a tree each node seeds along hypercube
  dimensions: members sorted by NodeID take their index as a cube position,
  and a node's first tree edges are the peers one bit away (as many as the
  cube has dimensions, at least `TreeDegree`), so an eager push crosses the
  mesh in about log2(N) hops; Plumtree's prunes and grafts then keep it a tree.
- **Per-peer pacing.** `PerPeerConfig` gives each peer its own adaptive
  interval, backpressure limit, bandwidth cap and priority class.
- **Roles, partitions and pausing.** `SetRole` changes the node's role and
  rebalances its tree edges (anchor peers are preferred as edges),
  `SetPartition` tombstones the node's records and republishes them under a new
  partition, and `Pause`/`Resume` stop and restart non-essential work under
  host pressure.
- **Content.** `ContentTopic` announces and fetches content-addressed blobs,
  whole or in chunks, behind a signed manifest (`BuildSignedManifest`,
  `ChunkBlob`).

## Use

```sh
go get github.com/bbmumford/swarm
```

```go
n, err := swarm.New(swarm.Config{
	NodeID:     id,   // the aether NodeID of priv's public key
	PrivKey:    priv,
	TreeDegree: 4,
	TrustCheck: trust, // func(swarm.Record) error: admit or refuse each proved record
})
if err != nil {
	return err
}
if err := swarm.Wire(n, transport); err != nil { // transport implements swarm.Transport
	return err
}
go n.Start(ctx)

unsub, _ := n.Subscribe("fleet.peer", func(r swarm.Record) error {
	// r is verified and has won its slot's merge
	return nil
})
defer unsub()

_ = n.Publish("fleet.peer", body)
rec, ok := n.Get("fleet.peer", someNode)
```

`TopicRecords`, `NodeRecords` and `GetKeyed` read the store; `PublishKeyed`,
`PublishTombstone`, `PublishKeyedTombstone` and `PublishObserverTombstone`
write it. `HLC` is the hybrid logical clock the records use, and
`VerifyRecord` checks a record's signature and its NodeID binding on its own. `topics.go` names the
topics the device agents use (`AgentPolicyTopic`, `AgentHealthTopic` and the
rest, each scoped by partition).

`WireVersions` returns the `swarm.frames` entry at `FramesVersion`, required, for
the wire version offer of every aether session a transport carries swarm frames
over, so a peer whose frames differ is refused at the handshake with
`aether.ErrWireVersionMismatch` naming `swarm.frames` before a stream opens.
`FramesVersion` changes with every change to `pb.Frame` or to what a node does
with any of its kinds.

| package | what it holds |
|---|---|
| `swarm` | `Node`, `New`, `Wire`, `Config`, `Record`, `Topic`, `Transport`, `HLC`, `ContentTopic`, `WireVersions` |
| `swarm/gossip` | the gossip frame family loom's exchange driver speaks: the G1, GB, G4 and G6 frame codecs and the bounded record pull, the record set and the store ports the driver reads, PEX, and the hypercube (with its extended routing) that the eager tree is seeded from |
| `swarm/proto/pb` | the protobuf messages generated from `proto/*.proto`: peer records, content adverts and fetches, and the device agents' topic payloads |
| `swarm/sim` | a deterministic network simulator that drives nodes on virtual time (`Config.NowFn`, `DisableBackgroundTicker`, `Node.Tick`), used by the tests |
| `swarm/swarmtest` | `AcceptAll` and `AcceptAllObservers`, the trust gates for tests that trust every proved node |
| `swarm/vivaldi` | Vivaldi network coordinates: a node's position in latency space, updated from round-trip samples, with each peer's predicted round trip smoothed by aether's `metrics.EWMA` |

## Dependencies

- `github.com/ORBTR/aether`: `NewNodeID`, the NodeID every record binds to,
  `WireVersions`, the type of the `swarm.frames` entry, and `metrics.EWMA`, the
  smoother `swarm/vivaldi` uses.
- `google.golang.org/protobuf`, for `proto/pb`.

## Used by

Importers in the ORBTR estate:

- `github.com/bbmumford/loom/node` and `github.com/bbmumford/loom/directory`:
  loom builds the platform mesh's swarm node over an aether transport.
- `github.com/ORBTR/agent/internal/core/wire` and
  `github.com/ORBTR/agent/internal/core/edge`: the device agent's mesh.
- `github.com/ORBTR/constellation/domain/storage/storage/meshxport` and
  `github.com/ORBTR/constellation/domain/identity/trust/partitionkeys`
  (`proto/pb` only).
- `github.com/ORBTR/node.orbtr.io`.
- `github.com/ORBTR/orb/internal/mesh`, `internal/control`, `internal/dispatch`,
  `internal/trust` and `cmd/orb-satellite`: the local inference cluster's state.

## Platforms and build

Pure Go, no cgo and no build tags. The module's `go` directive is 1.25.0.

## Licence

MIT. Copyright (c) 2026 Brandon Miller-Mumford. The full text is in
[LICENSE](LICENSE). `vivaldi/coords.go` is a port of pollen's
`pkg/coords/coords.go` (github.com/sambigeara/pollen) and keeps its own notice:
copyright 2026 Sam Lock, Apache-2.0.

## Contributing

[AGENTS.md](AGENTS.md) holds the repository's two rules, for people and coding
agents alike: no temporary documents in the repository, and conventional commit
messages that stand on their own. [CLAUDE.md](CLAUDE.md) imports it for Claude
Code.
