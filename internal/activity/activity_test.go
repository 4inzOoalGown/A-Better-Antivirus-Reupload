package activity

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

var now = time.Date(2026, 11, 30, 15, 0, 0, 0, time.Local)

func TestAddKeepsFiveWeeks(t *testing.T) {
	l := New(now)
	for i := 0; i < 60; i++ {
		l.Add(now.AddDate(0, 0, -i), 1, 0)
	}
	l.Add(now, 0, 2)
	if len(l.Days) != Keep || l.Days[0].Date != DayOf(now.AddDate(0, 0, -(Keep-1))) || l.Days[Keep-1].Date != DayOf(now) {
		t.Fatalf("%d days, %v … %v", len(l.Days), l.Days[0], l.Days[len(l.Days)-1])
	}
	if d := l.Days[Keep-1]; d.Quiet != 1 || d.Alerts != 2 || d.Touches() != 3 {
		t.Fatalf("today %+v", d)
	}
	// A clock far in the future, then back: never more than Keep entries.
	for i := 0; i < 50; i++ {
		l.Add(now.AddDate(1, 0, i), 1, 0)
	}
	l.tidy(now)
	if len(l.Days) > Keep {
		t.Fatalf("%d days", len(l.Days))
	}
}

func TestCountsAreCapped(t *testing.T) {
	l := New(now)
	l.Add(now, maxCount-1, 0)
	l.Add(now, 5, -3)
	l.SetBlocked(DayOf(now), maxCount*2, now)
	d := l.Last(1, now)[0]
	if d.Quiet != maxCount || d.Alerts != 0 || d.Blocked != maxCount {
		t.Fatalf("%+v", d)
	}
}

func TestSetBlockedOnlyGrows(t *testing.T) {
	l := New(now)
	day := DayOf(now)
	l.SetBlocked(day, 40, now)
	l.SetBlocked(day, 12, now) // NetShield restarted its count
	l.SetBlocked("not a day", 5, now)
	l.SetBlocked("2026-11-31", 5, now)
	if got := l.Last(1, now)[0].Blocked; got != 40 || len(l.Days) != 1 {
		t.Fatalf("%d, %v", got, l.Days)
	}
}

func TestLastFillsGaps(t *testing.T) {
	l := New(now)
	l.Add(now.AddDate(0, 0, -3), 2, 1)
	days := l.Last(30, now)
	if len(days) != 30 || days[29].Date != DayOf(now) || days[26].Touches() != 3 || days[0].Date != DayOf(now.AddDate(0, 0, -29)) {
		t.Fatalf("%v", days)
	}
	var nilLog *Log
	if len(nilLog.Last(7, now)) != 7 {
		t.Fatal("a missing log is zeros")
	}
}

// An update from a version without the log: it starts from the alert
// history (a touch per bait an alert names; tests aren't touches).
func TestSeedFromHistory(t *testing.T) {
	list := []*alerts.Alert{
		{Time: now.Add(-time.Hour), Status: "open", Baits: []alerts.BaitHit{{ID: "a"}, {ID: "b"}}},
		{Time: now.AddDate(0, 0, -2), Status: alerts.StatusNoted, Baits: []alerts.BaitHit{{ID: "a"}}},
		{Time: now.AddDate(0, 0, -2), Status: "open", Test: true, Baits: []alerts.BaitHit{{ID: "a"}}},
		{Time: now.AddDate(0, 0, -1), Status: "open"}, // about ABA itself
		{Time: now.AddDate(0, 0, -50), Status: "open", Baits: []alerts.BaitHit{{ID: "a"}}},
	}
	l := Seed(list, now)
	if !l.Seeded || !l.Since.Equal(now) {
		t.Fatalf("%+v", l)
	}
	days := l.Last(30, now)
	if days[29].Alerts != 2 || days[27].Quiet != 1 || days[27].Alerts != 0 || days[28].Touches() != 0 {
		t.Fatalf("%v", days[26:])
	}
	var total int
	for _, d := range l.Days {
		total += d.Touches()
	}
	if total != 3 {
		t.Fatalf("total %d", total)
	}
}

func TestRecorderFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "activity.json")
	seeded := 0
	// The seeded alert is from earlier today: a minute ago, unless that was
	// yesterday (the test running just after midnight).
	at := time.Now().Add(-time.Minute)
	if DayOf(at) != DayOf(time.Now()) {
		at = time.Now()
	}
	r := Open(p, func() []*alerts.Alert {
		seeded++
		return []*alerts.Alert{{Time: at, Status: "open", Baits: []alerts.BaitHit{{ID: "a"}}}}
	}, time.Now(), nil)
	r.Touch(time.Now(), true)
	r.Touch(time.Now(), false)
	r.Blocked(DayOf(time.Now()), 1240)
	r.Flush()
	if seeded != 1 {
		t.Fatal("not seeded once")
	}
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 && os.Getenv("GOOS") != "windows" && filepath.Separator == '/' {
		t.Fatalf("mode %v: the log is for administrators only", fi.Mode())
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), "\\") || len(b) > 4096 {
		t.Fatalf("file: %s", b)
	}
	// Opened again (the service restarted): the file, not a new seed.
	r2 := Open(p, func() []*alerts.Alert { seeded++; return nil }, time.Now(), nil)
	d := r2.Snapshot().Last(1, time.Now())[0]
	if seeded != 1 || d.Quiet != 1 || d.Alerts != 2 || d.Blocked != 1240 {
		t.Fatalf("seeded %d, %+v", seeded, d)
	}
	// Nothing new: nothing written.
	os.Remove(p)
	r2.Flush()
	if _, err := os.Stat(p); err == nil {
		t.Fatal("flushed without a change")
	}
}

func TestBadFilesAreStartedAgain(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"garbage": "{not json",
		"version": `{"version": 99, "days": []}`,
		"huge":    `{"version":1,"days":[` + strings.Repeat(`{"date":"2026-11-30","quiet":1},`, 4000) + `{"date":"2026-11-30"}]}`,
	} {
		p := filepath.Join(dir, name+".json")
		os.WriteFile(p, []byte(content), 0o600)
		if _, err := Load(p); err == nil {
			t.Errorf("%s: loaded", name)
		}
		r := Open(p, nil, now, nil)
		if l := r.Snapshot(); len(l.Days) != 0 || l.Seeded {
			t.Errorf("%s: %+v", name, l)
		}
	}
	// Broken entries in an otherwise good file are dropped.
	p := filepath.Join(dir, "entries.json")
	good, _ := json.Marshal(Log{Version: Version, Days: []Day{{Date: "junk", Quiet: 3}, {Date: DayOf(time.Now()), Quiet: -4, Alerts: 2}, {Date: DayOf(time.Now()), Alerts: 1}}})
	os.WriteFile(p, good, 0o600)
	l, err := Load(p)
	if err != nil || len(l.Days) != 1 || l.Days[0].Quiet != 0 || l.Days[0].Alerts != 3 {
		t.Fatalf("%+v %v", l, err)
	}
}
