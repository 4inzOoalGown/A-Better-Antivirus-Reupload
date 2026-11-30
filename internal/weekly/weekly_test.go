package weekly

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/activity"
	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// at is a time in November 2026 (Sunday the 29th, the 22nd…).
func at(day, hour, min int) time.Time {
	return time.Date(2026, 11, day, hour, min, 0, 0, time.Local)
}

func TestSlot(t *testing.T) {
	for _, c := range []struct{ now, want time.Time }{
		{at(29, 18, 0), at(29, 18, 0)},
		{at(29, 17, 59), at(22, 18, 0)},
		{time.Date(2026, 12, 2, 10, 0, 0, 0, time.Local), at(29, 18, 0)},
		{time.Date(2026, 12, 6, 23, 0, 0, 0, time.Local), time.Date(2026, 12, 6, 18, 0, 0, 0, time.Local)},
	} {
		if got := Slot(c.now); !got.Equal(c.want) {
			t.Errorf("Slot(%v) = %v, want %v", c.now, got, c.want)
		}
	}
}

func TestDue(t *testing.T) {
	on := at(1, 12, 0)
	sun := at(29, 18, 5)
	if Due(sun, time.Time{}, State{}) {
		t.Fatal("off: never")
	}
	if !Due(sun, on, State{}) {
		t.Fatal("Sunday evening, switched on weeks ago: due")
	}
	if Due(at(29, 17, 0), on, State{Sent: at(22, 18, 1), Tried: at(22, 18, 1), Tries: 1}) {
		t.Fatal("before Sunday's slot, last week's sent: not due")
	}
	if Due(sun, at(29, 18, 1), State{}) {
		t.Fatal("switched on after this week's slot: from next week")
	}
	// Sent: not again this week.
	st := Tried(State{}, sun, true)
	if Due(at(29, 19, 0), on, st) || Due(time.Date(2026, 12, 1, 12, 0, 0, 0, time.Local), on, st) {
		t.Fatal("sent twice in a week")
	}
	// Next week: due again.
	if !Due(time.Date(2026, 12, 6, 18, 0, 0, 0, time.Local), on, st) {
		t.Fatal("next Sunday: due")
	}
	// The computer was off on Sunday: Monday morning, at 9 and not before.
	if Due(at(30, 8, 59), on, State{}) || !Due(at(30, 9, 0), on, State{}) {
		t.Fatal("Monday: from 9:00")
	}
	if Due(at(29, 21, 0), on, State{}) {
		t.Fatal("not at night")
	}
	// Thursday: too late, the week is skipped.
	if Due(time.Date(2026, 12, 3, 10, 0, 0, 0, time.Local), on, State{}) {
		t.Fatal("Thursday: skipped")
	}
	// A failed try: again an hour later, four tries at most.
	st = Tried(State{}, sun, false)
	if Due(sun.Add(30*time.Minute), on, st) || !Due(sun.Add(time.Hour), on, st) {
		t.Fatal("retry after an hour")
	}
	now := sun
	for i := 0; i < 3; i++ {
		now = now.Add(time.Hour)
		st = Tried(st, now, false)
	}
	if st.Tries != 4 || Due(now.Add(2*time.Hour), on, st) {
		t.Fatalf("four tries: %+v", st)
	}
	// Next week the tries start over.
	next := time.Date(2026, 12, 6, 18, 0, 0, 0, time.Local)
	if !Due(next, on, st) || Tried(st, next, true).Tries != 1 {
		t.Fatal("tries start over")
	}
	// A clock that was far ahead and came back: not stuck.
	if !Due(sun, on, State{Sent: at(29, 18, 0).AddDate(1, 0, 0), Tried: at(29, 18, 0).AddDate(1, 0, 0), Tries: 4}) {
		t.Fatal("a sent time in the future blocks the summary")
	}
}

func TestMessage(t *testing.T) {
	title, body := Message(Week{Baits: 20, Healthy: 20, ShieldOn: true, Blocked: 1240, Computer: "DESKTOP-1"}, "PC")
	if title != "ABA weekly summary (DESKTOP-1)" || body != "All quiet this week: 20 baits armed, 0 catches, NetShield blocked 1,240 unwanted sites." {
		t.Fatalf("%q %q", title, body)
	}
	_, body = Message(Week{Baits: 20, Healthy: 18, Catches: 1, Quiet: 3, Waiting: 1}, "Mac")
	if body != "This week: 18 of 20 baits armed (2 need a look), 1 catch, 3 harmless touches noted. 1 alert waits for your answer on the Mac." {
		t.Fatal(body)
	}
	_, body = Message(Week{Baits: 1, Healthy: 1, Catches: 2}, "computer")
	if !strings.HasPrefix(body, "This week: 1 bait armed, 2 catches.") || !strings.Contains(body, "reports are in ABA") {
		t.Fatal(body)
	}
	if num(1234567) != "1,234,567" || num(999) != "999" || num(1000) != "1,000" {
		t.Fatal(num(1234567))
	}
}

func TestThisWeek(t *testing.T) {
	now := at(29, 18, 0)
	st := config.NewState()
	st.Baits["a"] = &config.BaitState{Status: "ok"}
	st.Baits["b"] = &config.BaitState{Status: "missing"}
	st.Baits["c"] = &config.BaitState{Status: "retired"}
	p := &alerts.Process{Image: `C:\x.exe`}
	list := []*alerts.Alert{
		{ID: "1", Time: now.Add(-time.Hour), Tier: config.TierCritical, Process: p, Status: "resolved", Note: "killed"},
		{ID: "2", Time: now.Add(-2 * time.Hour), Tier: config.TierInfo, Process: p, Status: alerts.StatusNoted},
		{ID: "3", Time: now.Add(-3 * time.Hour), Tier: config.TierCritical, Process: p, Status: "open", Test: true},
		{ID: "4", Time: now.Add(-4 * time.Hour), Tier: config.TierCritical, Process: p, Status: "resolved", Note: "you trusted this program"},
		{ID: "5", Time: now.AddDate(0, 0, -8), Tier: config.TierCritical, Process: p, Status: "resolved"},
	}
	days := []activity.Day{{Quiet: 2, Alerts: 1, Blocked: 100}, {Quiet: 1, Blocked: 40}}
	w := This(now, st, list, days, true)
	if w.Baits != 2 || w.Healthy != 1 || w.Catches != 1 || w.Quiet != 3 || w.Blocked != 140 || !w.ShieldOn || w.Waiting != 0 {
		t.Fatalf("%+v", w)
	}
}
