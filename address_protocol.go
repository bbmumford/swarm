// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"github.com/ORBTR/aether"
	pb "github.com/bbmumford/swarm/proto/pb"
)

// AddressProtocol is the aether transport a PeerRecord address's Transport
// names. Every reader of an advertised address (loom's directory projection,
// its address table and reach bridge, the mesh agent's address table) names
// the transport by this protocol's String, so a record carries one vocabulary
// from the advertiser to the dialer. UNKNOWN and a value outside the enum are
// aether.ProtoUnknown, which readers skip.
func AddressProtocol(t pb.Address_Transport) aether.Protocol {
	switch t {
	case pb.Address_NOISE:
		return aether.ProtoNoise
	case pb.Address_WS:
		return aether.ProtoWebSocket
	case pb.Address_GRPC:
		return aether.ProtoGRPC
	case pb.Address_TLS:
		return aether.ProtoTLS
	default:
		return aether.ProtoUnknown
	}
}
