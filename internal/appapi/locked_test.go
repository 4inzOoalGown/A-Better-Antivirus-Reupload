package appapi

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The locked view is built from config.Public only: nothing in it may name
// a bait, a path, a program or how ABA responds.
func TestLockedLeaksNothing(t *testing.T) {
	src, a := frozenSource(alerts.SentSome)
	cfg := baseConfig()
	cfg.Preset = "alert"
	p := config.MakePublic(cfg, src.State, "v0.10.2", len(src.Alerts), 1)
	b, _ := json.Marshal(LockedView(p, "v0.10.2", a.ID, now))
	s := strings.ToLower(string(b))
	for _, secret := range []string{"nitrogen", `\\users`, "discord", "chrome", "passwords", "alert only", "\"preset", "balanced", "9120", "token"} {
		if strings.Contains(s, strings.ToLower(secret)) {
			t.Errorf("locked view shows %q: %s", secret, b)
		}
	}
	// Only these fields, ever (a new one needs a look at what it shows).
	var m map[string]any
	json.Unmarshal(b, &m)
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	want := map[string]bool{"schema": true, "mode": true, "version": true, "state": true, "headline": true, "somethingFrozen": true,
		"isolated": true, "baits": true, "baitsHealthy": true, "openAlerts": true, "heartbeat": true, "health": true, "alert": true}
	for _, k := range keys {
		if !want[k] {
			t.Errorf("new field in the locked view: %s", k)
		}
	}
	l := LockedView(p, "v0.10.2", a.ID, now)
	if l.State != "frozen" || !l.SomethingFrozen || l.Alert != a.ID {
		t.Errorf("got %+v", l)
	}
}

func TestLockedStates(t *testing.T) {
	if l := LockedView(nil, "v1", "", now); l.State != "stopped" {
		t.Errorf("no status: %s", l.State)
	}
	st := baseState()
	st.Heartbeat = now.Add(-10 * 60 * 1e9)
	if l := LockedView(config.MakePublic(baseConfig(), st, "v1", 0, 0), "v1", "", now); l.State != "stopped" {
		t.Errorf("stale: %s", l.State)
	}
	st = baseState()
	st.Baits["discord"].Status = "missing"
	if l := LockedView(config.MakePublic(baseConfig(), st, "v1", 0, 0), "v1", "", now); l.State != "attention" {
		t.Errorf("missing bait: %s", l.State)
	}
	st = baseState()
	st.Blocked = []config.BlockedProgram{{Path: `C:\x.exe`, AlertID: "20261101-000000-aaaa"}} // killed: stays blocked
	if l := LockedView(config.MakePublic(baseConfig(), st, "v1", 3, 0), "v1", "", now); l.State != "protected" || l.SomethingFrozen {
		t.Errorf("a killed program's block: %+v", l)
	}
	if l := LockedView(config.MakePublic(baseConfig(), st, "v1", 3, 1), "v1", "", now); l.State != "frozen" {
		t.Errorf("cut off and waiting: %s", l.State)
	}
	if l := LockedView(config.MakePublic(baseConfig(), baseState(), "v1", 0, 0), "v1", "", now); l.State != "protected" || !reflect.DeepEqual(l.Health, healthItems(serviceHealth())) {
		t.Errorf("protected: %+v", l)
	}
}

// publicOf is the status file the service writes for src (service.publish).
func publicOf(src *Source) *config.Public {
	// What the service writes (alerts.CountsIn), of what Load reads.
	list := src.Alerts
	if len(list) > alerts.Window {
		list = list[:alerts.Window]
	}
	open, waiting, cut := alerts.CountsOf(list, src.State)
	p := config.MakePublic(src.Config, src.State, "v1", len(src.Alerts), open)
	p.CutOff, p.Waiting = &cut, &waiting
	return p
}

// Home and the locked view say the same thing about the same PC. They
// didn't, right after a safe test: the test's alert stays open (it waits
// for nothing), and a program killed long ago stays cut off for good, so the
// locked view (any block + any open alert) said "Something is frozen" while
// Home said "Protected".
func TestLockedAgreesWithHome(t *testing.T) {
	afterTest := func() *Source {
		s := protectedSource()
		killed := oldStealer()
		s.State.Blocked = []config.BlockedProgram{{Path: killed.Process.Image, AlertID: killed.ID, Since: killed.Time}}
		tc := testCatch()
		tc.ID, tc.Status, tc.Time = "20261127-150000-7e57", "open", now.Add(-time.Minute)
		s.Alerts = append([]*alerts.Alert{tc}, s.Alerts...)
		return s
	}
	cutOffWaiting := func() *Source {
		s, _ := frozenSource(alerts.SentSome)
		s.State.Frozen = nil // ended by itself; its internet is still cut
		return s
	}
	// One that waits, behind more quiet ones than the status file used to
	// count (it looked at 100, the app at 500).
	manyQuiet := func() *Source {
		s, _ := frozenSource(alerts.SentSome)
		s.State.Frozen = nil
		for i := 0; i < 150; i++ {
			q := testCatch()
			q.ID, q.Status, q.Time = fmt.Sprintf("20261127-%06d-q%03d", 160000+i, i), "closed", now.Add(-time.Duration(i)*time.Second)
			s.Alerts = append([]*alerts.Alert{q}, s.Alerts...)
		}
		return s
	}
	if alerts.Window != maxAlerts {
		t.Fatalf("the status file counts %d alerts, the app reads %d", alerts.Window, maxAlerts)
	}
	for _, c := range []struct {
		name  string
		src   *Source
		state string
	}{
		{"waiting, behind 150 quiet alerts", manyQuiet(), "frozen"},
		{"protected", protectedSource(), "protected"},
		{"right after a safe test", afterTest(), "protected"},
		{"frozen now", func() *Source { s, _ := frozenSource(alerts.SentSome); return s }(), "frozen"},
		{"cut off, waiting for an answer", cutOffWaiting(), "frozen"},
	} {
		sn := c.src.Snapshot()
		home := sn.Protection.State
		l := LockedView(publicOf(c.src), "v1", "", now)
		if home != c.state || l.State != c.state || l.SomethingFrozen != (c.state == "frozen") {
			t.Errorf("%s: Home %q, locked %q (somethingFrozen %v), want %q", c.name, home, l.State, l.SomethingFrozen, c.state)
		}
		// "ABA caught something: an administrator needs to decide" only when Home has something waiting
		if l.OpenAlerts != len(sn.Waiting) {
			t.Errorf("%s: locked view says %d waiting, Home %d", c.name, l.OpenAlerts, len(sn.Waiting))
		}
	}
	// A status file from an older service (no cut-off count) still works.
	old := publicOf(afterTest())
	old.CutOff = nil
	old.Blocked, old.OpenAlerts = 1, 1
	if l := LockedView(old, "v1", "", now); l.State != "frozen" {
		t.Errorf("old status file: %s", l.State)
	}
}
