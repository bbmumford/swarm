// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package swarm

import (
	"testing"

	"github.com/ORBTR/aether"
	pb "github.com/bbmumford/swarm/proto/pb"
)

// Every advertised transport reads back as its aether protocol, the TLS
// bootstrap as ProtoTLS, and each name it writes reads back as the same
// protocol through aether.ParseProtocol.
func TestAddressProtocolNamesEveryTransport(t *testing.T) {
	want := map[pb.Address_Transport]aether.Protocol{
		pb.Address_NOISE: aether.ProtoNoise,
		pb.Address_WS:    aether.ProtoWebSocket,
		pb.Address_GRPC:  aether.ProtoGRPC,
		pb.Address_TLS:   aether.ProtoTLS,
	}
	for v := range pb.Address_Transport_name {
		tr := pb.Address_Transport(v)
		got := AddressProtocol(tr)
		if tr == pb.Address_UNKNOWN {
			if got != aether.ProtoUnknown {
				t.Errorf("AddressProtocol(UNKNOWN) = %v, want ProtoUnknown", got)
			}
			continue
		}
		if w, ok := want[tr]; !ok || got != w {
			t.Errorf("AddressProtocol(%v) = %v, want %v", tr, got, w)
		}
		if back := aether.ParseProtocol(got.String()); back != got {
			t.Errorf("%v's name %q reads back as %v", tr, got.String(), back)
		}
	}
	if got := AddressProtocol(pb.Address_Transport(99)); got != aether.ProtoUnknown {
		t.Errorf("AddressProtocol(99) = %v, want ProtoUnknown", got)
	}
}
