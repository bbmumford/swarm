// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import "github.com/bbmumford/swarm/gossip"

// hypercubeRank ranks peers for the eager tree (bestTreeEdges) by the one
// hypercube the gossip package defines: the members, self and every peer,
// are placed on a cube by sorted NodeID, which every node holding the same
// member set computes alike, and gossip.Hypercube.TreeRank orders dimension
// neighbours first, lowest dimension first, then every other peer by XOR
// distance. Seeding the tree in this order makes a node's eager edges its cube
// edges, so while the tree holds an eager push reaches every member in at most
// gossip.Dims hops, and Plumtree's prunes then thin the cube to a tree.
func hypercubeRank(self NodeID, peers []NodeID) map[NodeID]int {
	members := make([]string, 0, len(peers)+1)
	members = append(members, string(self))
	for _, p := range peers {
		if p != self {
			members = append(members, string(p))
		}
	}
	cube := gossip.NewHypercube(string(self))
	cube.Rebuild(members)
	ranked := cube.TreeRank()
	rank := make(map[NodeID]int, len(ranked))
	for id, r := range ranked {
		rank[NodeID(id)] = r
	}
	return rank
}
