// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package netpolicy

import "time"

// GradedTable is a table with a profile for each of the four links, tightening
// from ethernet to cellular: wider gossip and probe intervals, longer retries
// and keepalives, smaller fan-out, snapshot chunks and hypercube, and paced
// reconciliation on VPN and cellular. An unknown link takes WiFi's profile, a
// tighter link applies after a minute, and a rising RTT with loss on a
// draining battery tightens one rung. The swarm Node resolves it when its
// Config names no Engine.
func GradedTable() Table {
	return Table{
		Profiles: map[Link]Profile{
			LinkEthernet: {
				GossipMin: 5 * time.Second, GossipBase: 15 * time.Second, GossipMax: 60 * time.Second,
				FreshnessProbeMin: 30 * time.Second, FreshnessProbeMax: 2 * time.Minute,
				RumorRetryInitial: 200 * time.Millisecond, RumorRetryMax: 5 * time.Second,
				RumorFanout: 6, ReconcilePacing: 0, SnapshotChunkMax: 256 * 1024,
				SnapshotShardCount: 4, HypercubeMaxDims: 8,
				KeepaliveInterval: 10 * time.Second, MissedKeepalives: 3, RTTCeiling: 150 * time.Millisecond,
			},
			LinkWiFi: {
				GossipMin: 10 * time.Second, GossipBase: 30 * time.Second, GossipMax: 120 * time.Second,
				FreshnessProbeMin: 45 * time.Second, FreshnessProbeMax: 3 * time.Minute,
				RumorRetryInitial: 400 * time.Millisecond, RumorRetryMax: 8 * time.Second,
				RumorFanout: 4, ReconcilePacing: 0, SnapshotChunkMax: 128 * 1024,
				SnapshotShardCount: 4, HypercubeMaxDims: 6,
				KeepaliveInterval: 15 * time.Second, MissedKeepalives: 3, RTTCeiling: 250 * time.Millisecond,
			},
			LinkVPN: {
				GossipMin: 15 * time.Second, GossipBase: 45 * time.Second, GossipMax: 180 * time.Second,
				FreshnessProbeMin: 60 * time.Second, FreshnessProbeMax: 4 * time.Minute,
				RumorRetryInitial: 600 * time.Millisecond, RumorRetryMax: 12 * time.Second,
				RumorFanout: 3, ReconcilePacing: 64 * 1024, SnapshotChunkMax: 64 * 1024,
				SnapshotShardCount: 5, HypercubeMaxDims: 4,
				KeepaliveInterval: 20 * time.Second, MissedKeepalives: 3, RTTCeiling: 400 * time.Millisecond,
			},
			LinkCellular: {
				GossipMin: 30 * time.Second, GossipBase: 60 * time.Second, GossipMax: 5 * time.Minute,
				FreshnessProbeMin: 2 * time.Minute, FreshnessProbeMax: 10 * time.Minute,
				RumorRetryInitial: time.Second, RumorRetryMax: 20 * time.Second,
				RumorFanout: 2, ReconcilePacing: 8 * 1024, SnapshotChunkMax: 32 * 1024,
				SnapshotShardCount: 6, HypercubeMaxDims: 3,
				KeepaliveInterval: 30 * time.Second, MissedKeepalives: 4, RTTCeiling: time.Second,
			},
		},
		Fallback:        LinkWiFi,
		ConfirmWindow:   time.Minute,
		PredictiveSteps: 1,
		RTTRiseFactor:   1.2,
		LossThreshold:   0.1,
		BaselineGain:    0.25,
		Ramp:            30 * time.Second,
		MaxSignalAge:    2 * time.Minute,
	}
}

// TwoTierTable is a table with one profile for every link but cellular and a
// cellular profile with wider intervals, paced reconciliation, small snapshot
// chunks and serial snapshot transfer. A battery under a fifth and draining
// takes the cellular profile at once; a rising RTT with loss on a draining
// battery moves to it after the confirm window; an RTT above 200 ms raises
// GossipMin to 10 s and the first rumor retry to 500 ms.
func TwoTierTable() Table {
	wired := Profile{
		GossipMin: 2 * time.Second, GossipBase: 10 * time.Second, GossipMax: 60 * time.Second,
		FreshnessProbeMin: 30 * time.Second, FreshnessProbeMax: 5 * time.Minute,
		RumorRetryInitial: 200 * time.Millisecond, RumorRetryMax: 5 * time.Second,
		RumorFanout: 1, ReconcilePacing: 0, SnapshotChunkMax: 64 * 1024,
		SnapshotShardCount: 2, HypercubeMaxDims: 0,
		KeepaliveInterval: 15 * time.Second, MissedKeepalives: 3, RTTCeiling: 200 * time.Millisecond,
	}
	return Table{
		Profiles: map[Link]Profile{
			LinkUnknown:  wired,
			LinkEthernet: wired,
			LinkWiFi:     wired,
			LinkVPN:      wired,
			LinkCellular: {
				GossipMin: 15 * time.Second, GossipBase: 60 * time.Second, GossipMax: 30 * time.Minute,
				FreshnessProbeMin: 60 * time.Second, FreshnessProbeMax: 10 * time.Minute,
				RumorRetryInitial: time.Second, RumorRetryMax: 60 * time.Second,
				RumorFanout: 1, ReconcilePacing: 8 * 1024, SnapshotChunkMax: 8 * 1024,
				SnapshotShardCount: 1, HypercubeMaxDims: 3,
				KeepaliveInterval: 30 * time.Second, MissedKeepalives: 4, RTTCeiling: time.Second,
			},
		},
		Fallback:            LinkEthernet,
		ConfirmWindow:       time.Minute,
		PredictiveSteps:     3,
		RTTRiseFactor:       1.2,
		LossThreshold:       0.05,
		BaselineGain:        0.25,
		RescueLevel:         0.2,
		HighRTT:             200 * time.Millisecond,
		HighRTTGossipMin:    10 * time.Second,
		HighRTTRetryInitial: 500 * time.Millisecond,
		Ramp:                30 * time.Second,
		MaxSignalAge:        2 * time.Minute,
	}
}
