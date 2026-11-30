// Copyright (c) 2026 Brandon Miller-Mumford.
// Licensed under the MIT License; see LICENSE.

package netpolicy

import (
	"errors"
	"math"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time             { return c.t }
func (c *clock) add(d time.Duration)        { c.t = c.t.Add(d) }
func (c *clock) set(t time.Time)            { c.t = t }
func newClock() *clock                      { return &clock{t: time.Unix(1_000_000, 0)} }
func linkOf(e *Engine) Link                 { return e.Current().Link }
func profileOf(e *Engine, c *clock) Profile { return e.Current().Profile(c.now()) }

func newEngine(t *testing.T, tb Table) (*Engine, *clock) {
	t.Helper()
	c := newClock()
	e, err := New(tb, c.now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e, c
}

// settle moves e onto l by reading it, waiting out the confirm window and
// reading it again.
func settle(t *testing.T, e *Engine, c *clock, l Link) {
	t.Helper()
	e.Update(Signals{Link: l, Loss: -1})
	c.add(e.table.ConfirmWindow)
	e.Update(Signals{Link: l, Loss: -1})
	if got := linkOf(e); got != l {
		t.Fatalf("settle: link %s, want %s", got, l)
	}
}

func TestBothTablesValidateAndABrokenOneIsRefused(t *testing.T) {
	for name, tb := range map[string]Table{"graded": GradedTable(), "two-tier": TwoTierTable()} {
		if _, err := New(tb, nil); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	tb := GradedTable()
	tb.Fallback = LinkUnknown
	if _, err := New(tb, nil); !errors.Is(err, ErrInvalidTable) {
		t.Errorf("a fallback with no profile: err %v, want ErrInvalidTable", err)
	}
	tb = GradedTable()
	p := tb.Profiles[LinkVPN]
	p.MissedKeepalives = 0
	tb.Profiles[LinkVPN] = p
	if _, err := New(tb, nil); !errors.Is(err, ErrInvalidTable) {
		t.Errorf("a zero missed-keepalive limit: err %v, want ErrInvalidTable", err)
	}
}

func TestTheEngineStartsOnTheFallbackProfile(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	s := e.Current()
	if s.Generation != 1 || s.Link != LinkWiFi || s.Reason != ReasonStart {
		t.Fatalf("start: generation %d link %s reason %d", s.Generation, s.Link, s.Reason)
	}
	if got, want := profileOf(e, c), GradedTable().Profiles[LinkWiFi]; got != want {
		t.Fatalf("start profile %+v, want WiFi's %+v", got, want)
	}
}

func TestATighterLinkWaitsForTheConfirmWindow(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	if got := linkOf(e); got != LinkWiFi {
		t.Fatalf("at once: link %s, want wifi until the window passes", got)
	}
	c.add(59 * time.Second)
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	if got := linkOf(e); got != LinkWiFi {
		t.Fatalf("after 59s: link %s, want wifi", got)
	}
	c.add(time.Second)
	s := e.Update(Signals{Link: LinkCellular, Loss: -1})
	if s.Link != LinkCellular || s.Reason != ReasonLink || s.Generation != 2 {
		t.Fatalf("after 60s: link %s reason %d generation %d, want cellular by link at generation 2", s.Link, s.Reason, s.Generation)
	}
}

func TestALooserLinkAppliesAtOnce(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	settle(t, e, c, LinkCellular)
	s := e.Update(Signals{Link: LinkEthernet, Loss: -1})
	if s.Link != LinkEthernet {
		t.Fatalf("loosening: link %s, want ethernet at once", s.Link)
	}
	if got, want := profileOf(e, c).GossipMin, 5*time.Second; got != want {
		t.Fatalf("loosening: GossipMin %v, want ethernet's %v", got, want)
	}
}

func TestALowDrainingBatteryTakesTheCellularProfileAtOnce(t *testing.T) {
	e, _ := newEngine(t, TwoTierTable())
	if s := e.Update(Signals{Link: LinkEthernet, Loss: -1, Battery: 0.1}); s.Link != LinkEthernet {
		t.Fatalf("a low battery on mains: link %s, want ethernet", s.Link)
	}
	if s := e.Update(Signals{Link: LinkEthernet, Loss: -1, Draining: true}); s.Link != LinkEthernet {
		t.Fatalf("draining with no level: link %s, want ethernet", s.Link)
	}
	s := e.Update(Signals{Link: LinkEthernet, Loss: -1, Battery: 0.1, Draining: true})
	if s.Link != LinkCellular || s.Reason != ReasonRescue {
		t.Fatalf("a low draining battery: link %s reason %d, want cellular by rescue at once", s.Link, s.Reason)
	}
	if s := e.Update(Signals{Link: LinkEthernet, Loss: -1, Battery: 0.5, Draining: true}); s.Link != LinkEthernet {
		t.Fatalf("a recharged battery: link %s, want ethernet at once", s.Link)
	}
}

func TestARisingRTTWithLossOnADrainingBatteryTightensOneRung(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	e.Update(Signals{Link: LinkEthernet, RTT: 100 * time.Millisecond, Loss: 0})
	rising := Signals{Link: LinkEthernet, RTT: 200 * time.Millisecond, Loss: 0.2}
	e.Update(rising)
	c.add(time.Minute)
	if s := e.Update(rising); s.Link != LinkEthernet {
		t.Fatalf("not draining: link %s, want ethernet", s.Link)
	}
	rising.Draining = true
	e.Update(rising)
	c.add(time.Minute)
	s := e.Update(rising)
	if s.Link != LinkWiFi || s.Reason != ReasonPredictive {
		t.Fatalf("rising RTT with loss while draining: link %s reason %d, want wifi by prediction", s.Link, s.Reason)
	}
}

func TestAStaleReadingResolvesAsNoReading(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	s := e.Update(Signals{Link: LinkEthernet, Loss: -1, At: c.now().Add(-3 * time.Minute)})
	if s.Link != LinkUnknown || s.Reason != ReasonStale {
		t.Fatalf("a stale reading: link %s reason %d, want unknown as stale", s.Link, s.Reason)
	}
	if got, want := profileOf(e, c), GradedTable().Profiles[LinkWiFi]; got != want {
		t.Fatalf("a stale reading's profile %+v, want the fallback's", got)
	}
	if s := e.Update(Signals{Link: LinkEthernet, Loss: -1, At: c.now().Add(-time.Minute)}); s.Link != LinkEthernet {
		t.Fatalf("a fresh reading: link %s, want ethernet", s.Link)
	}
}

func TestMalformedValuesReadAsUnknown(t *testing.T) {
	e, c := newEngine(t, TwoTierTable())
	s := e.Update(Signals{Link: Link(9), RTT: -time.Second, Loss: 2, Battery: math.NaN(), Draining: true})
	if s.Link == LinkCellular {
		t.Fatalf("malformed battery and loss took the rescue profile")
	}
	if got := profileOf(e, c).GossipMin; got != 2*time.Second {
		t.Fatalf("a negative RTT widened GossipMin to %v", got)
	}
}

func TestAHighRTTWidensGossipMinAndTheFirstRetry(t *testing.T) {
	e, c := newEngine(t, TwoTierTable())
	s := e.Update(Signals{Link: LinkEthernet, RTT: 300 * time.Millisecond, Loss: -1})
	p := profileOf(e, c)
	if s.Reason != ReasonRTT || p.GossipMin != 10*time.Second || p.RumorRetryInitial != 500*time.Millisecond {
		t.Fatalf("a high RTT: reason %d GossipMin %v retry %v, want 10s and 500ms by RTT", s.Reason, p.GossipMin, p.RumorRetryInitial)
	}
	if p.GossipBase < p.GossipMin || p.RumorRetryMax < p.RumorRetryInitial {
		t.Fatalf("widening left an incoherent profile %+v", p)
	}
	e.Update(Signals{Link: LinkEthernet, RTT: 100 * time.Millisecond, Loss: -1})
	if got := profileOf(e, c).GossipMin; got != 2*time.Second {
		t.Fatalf("a low RTT again: GossipMin %v, want 2s", got)
	}
}

func TestPacingAndChunkRampInAStraightLine(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	settle(t, e, c, LinkVPN)
	c.add(time.Minute)
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	c.add(time.Minute)
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	c.add(15 * time.Second)
	p := profileOf(e, c)
	if p.ReconcilePacing != 36*1024 || p.SnapshotChunkMax != 48*1024 {
		t.Fatalf("half way: pacing %d chunk %d, want %d and %d", p.ReconcilePacing, p.SnapshotChunkMax, 36*1024, 48*1024)
	}
	if p.GossipMin != 30*time.Second {
		t.Fatalf("half way: GossipMin %v, want cellular's at once", p.GossipMin)
	}
	c.add(15 * time.Second)
	if p := profileOf(e, c); p.ReconcilePacing != 8*1024 || p.SnapshotChunkMax != 32*1024 {
		t.Fatalf("at the end: pacing %d chunk %d, want cellular's", p.ReconcilePacing, p.SnapshotChunkMax)
	}
}

func TestAChangeOutOfUnpacedAppliesAtOnce(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	e.Update(Signals{Link: LinkVPN, Loss: -1})
	c.add(time.Minute)
	e.Update(Signals{Link: LinkVPN, Loss: -1})
	c.add(time.Second)
	if got := profileOf(e, c).ReconcilePacing; got != 64*1024 {
		t.Fatalf("unpaced to paced: pacing %d a second in, want %d at once", got, 64*1024)
	}
}

func TestARampInterruptedMidwayStartsFromTheValuesInForce(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	settle(t, e, c, LinkVPN)
	c.add(time.Minute)
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	c.add(time.Minute)
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	c.add(15 * time.Second)
	e.Update(Signals{Link: LinkEthernet, Loss: -1})
	c.add(15 * time.Second)
	if got, want := profileOf(e, c).SnapshotChunkMax, 48*1024+(256*1024-48*1024)/2; got != want {
		t.Fatalf("an interrupted ramp: chunk %d half way, want %d, from the 48 KiB in force", got, want)
	}
}

func TestASnapshotIsNeverEditedAfterPublication(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	s1 := e.Current()
	gen, link, prof := s1.Generation, s1.Link, s1.Profile(c.now())
	s2 := e.Update(Signals{Link: LinkEthernet, Loss: -1})
	if s2 == s1 || s2.Generation != gen+1 {
		t.Fatalf("a change published generation %d over %d", s2.Generation, gen)
	}
	if s1.Generation != gen || s1.Link != link || s1.Profile(c.now()) != prof {
		t.Fatalf("the published snapshot changed: generation %d link %s", s1.Generation, s1.Link)
	}
}

func TestSubscribersSeeEachPublicationAndNoRepeat(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	var got []uint64
	e.Subscribe(func(s *Snapshot) { got = append(got, s.Generation) })
	e.Update(Signals{Link: LinkEthernet, Loss: -1})
	e.Update(Signals{Link: LinkEthernet, Loss: -1})
	c.add(time.Second)
	e.Update(Signals{Link: LinkWiFi, Loss: -1})
	c.add(time.Minute)
	e.Update(Signals{Link: LinkWiFi, Loss: -1})
	if len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("subscriber saw generations %v, want [2 3]", got)
	}
}

func TestAClockSteppedBackRestartsTheConfirmWindow(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	start := c.now()
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	c.set(start.Add(-time.Minute))
	e.Update(Signals{Link: LinkCellular, Loss: -1})
	c.set(start)
	if s := e.Update(Signals{Link: LinkCellular, Loss: -1}); s.Link != LinkCellular {
		t.Fatalf("a minute after the clock stepped back: link %s, want cellular", s.Link)
	}
}

func TestOverridesNeedAPeerAndAPrincipal(t *testing.T) {
	e, _ := newEngine(t, GradedTable())
	p := GradedTable().Profiles[LinkCellular]
	if err := e.SetPeerOverride("", "operator", p); !errors.Is(err, ErrNoPeer) {
		t.Errorf("no peer: err %v", err)
	}
	if err := e.SetPeerOverride("peer-a", "", p); !errors.Is(err, ErrUnattributed) {
		t.Errorf("no principal: err %v", err)
	}
	if err := e.ClearPeerOverride("peer-a", ""); !errors.Is(err, ErrUnattributed) {
		t.Errorf("clearing with no principal: err %v", err)
	}
}

func TestAnOverrideOutsideTheTableIsRefused(t *testing.T) {
	e, _ := newEngine(t, GradedTable())
	p := GradedTable().Profiles[LinkEthernet]
	p.KeepaliveInterval = time.Millisecond
	if err := e.SetPeerOverride("peer-a", "operator", p); !errors.Is(err, ErrOutOfBounds) {
		t.Errorf("a keepalive below every profile's: err %v", err)
	}
	p = GradedTable().Profiles[LinkEthernet]
	p.RumorFanout = 100
	if err := e.SetPeerOverride("peer-a", "operator", p); !errors.Is(err, ErrOutOfBounds) {
		t.Errorf("a fan-out above every profile's: err %v", err)
	}
	p = GradedTable().Profiles[LinkEthernet]
	p.GossipBase = p.GossipMin - 1
	if err := e.SetPeerOverride("peer-a", "operator", p); !errors.Is(err, ErrOutOfBounds) {
		t.Errorf("an incoherent profile: err %v", err)
	}
}

func TestAnOverrideAppliesToItsPeerOnlyAndIsAudited(t *testing.T) {
	e, c := newEngine(t, GradedTable())
	var events []OverrideEvent
	e.OnOverride(func(ev OverrideEvent) { events = append(events, ev) })
	p := GradedTable().Profiles[LinkCellular]
	if err := e.SetPeerOverride("peer-a", "operator", p); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := e.PeerProfile("peer-a", c.now()); got != p {
		t.Fatalf("peer-a's profile %+v, want its override", got)
	}
	if got, want := e.PeerProfile("peer-b", c.now()), profileOf(e, c); got != want {
		t.Fatalf("peer-b's profile %+v, want the published one", got)
	}
	if err := e.ClearPeerOverride("peer-a", "operator"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if err := e.ClearPeerOverride("peer-a", "operator"); err != nil {
		t.Fatalf("second clear: %v", err)
	}
	if got, want := e.PeerProfile("peer-a", c.now()), profileOf(e, c); got != want {
		t.Fatalf("peer-a after clearing: %+v, want the published one", got)
	}
	if len(events) != 2 || events[0].By != "operator" || events[0].Cleared || !events[1].Cleared || events[1].Peer != "peer-a" {
		t.Fatalf("audit events %+v, want one set and one clear by operator", events)
	}
}
