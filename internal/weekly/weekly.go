// Package weekly is the weekly phone summary: off unless switched on
// (`aba phone weekly on`, the app's Settings), one short message a week
// through the phone alerts already set up, never without them.
//
// When: Sunday at 18:00, local time. A computer that's off or asleep then
// sends it when it's next on, until Wednesday's end, and only between 9:00
// and 21:00 (nobody's phone buzzes with a summary at night); after that the
// week is skipped. A try that fails is tried again an hour later, four
// times at most.
//
// What: counts only, never a path, a program's name, a site or a secret:
// baits armed, catches this week, harmless touches, what NetShield blocked,
// and whether something waits for an answer on the computer.
package weekly

import (
	"fmt"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/activity"
	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// When the summary goes (local time).
const (
	slotDay  = time.Sunday
	slotHour = 18
	// catchUp: a computer that was off at the slot sends it this long after.
	catchUp = 3*24*time.Hour + 6*time.Hour // until Wednesday 24:00
	// dayStart, dayEnd: never outside these hours.
	dayStart, dayEnd = 9, 21
	retryEvery       = time.Hour
	maxTries         = 4
)

// State is what the service keeps about the summary (config.State.Weekly):
// the last one that went out, the last try, and how many tries this week's had.
type State = config.WeeklyState

// Slot is the summary's time this week: the last Sunday 18:00 at or before now.
func Slot(now time.Time) time.Time {
	now = now.Local()
	d := time.Date(now.Year(), now.Month(), now.Day(), slotHour, 0, 0, 0, time.Local)
	for d.Weekday() != slotDay || d.After(now) {
		d = d.AddDate(0, 0, -1)
	}
	return d
}

// Due reports whether a summary should go now: switched on since on, this
// week's not sent, the computer was on in time for it, it's daytime, and
// the tries for it aren't used up.
func Due(now, on time.Time, st State) bool {
	if on.IsZero() {
		return false
	}
	slot := Slot(now)
	local := now.Local()
	switch {
	case on.After(slot):
		return false // switched on after this week's: from next week
	case now.Sub(slot) > catchUp:
		return false // too late for this week's
	case local.Hour() < dayStart || local.Hour() >= dayEnd:
		return false
	case !st.Sent.Before(slot) && !st.Sent.After(now.Add(24*time.Hour)):
		return false // sent (a time far in the future is a clock that moved: not this week's)
	}
	if st.Tried.Before(slot) || st.Tried.After(now.Add(24*time.Hour)) {
		return true // not tried this week
	}
	return st.Tries < maxTries && now.Sub(st.Tried) >= retryEvery
}

// Tried is st after a try at now; ok says whether it went out.
func Tried(st State, now time.Time, ok bool) State {
	if st.Tried.Before(Slot(now)) || st.Tried.After(now.Add(24*time.Hour)) {
		st.Tries = 0
	}
	st.Tried, st.Tries = now, st.Tries+1
	if ok {
		st.Sent = now
	}
	return st
}

// Week is what the summary says.
type Week struct {
	Baits, Healthy int // planted, and in place
	Catches        int // programs caught this week
	Quiet          int // harmless touches noted this week
	Waiting        int // alerts waiting for an answer now
	ShieldOn       bool
	Blocked        int // what NetShield blocked this week
	Computer       string
}

// Message is the summary's title and text.
func Message(w Week, pc string) (title, body string) {
	title = "ABA weekly summary"
	if w.Computer != "" {
		title += " (" + w.Computer + ")"
	}
	var parts []string
	switch {
	case w.Baits == 0:
		parts = append(parts, "no baits planted")
	case w.Healthy < w.Baits:
		parts = append(parts, fmt.Sprintf("%s of %s baits armed (%s)", num(w.Healthy), num(w.Baits), plural(w.Baits-w.Healthy, "needs a look", "need a look")))
	default:
		parts = append(parts, plural(w.Baits, "bait armed", "baits armed"))
	}
	parts = append(parts, plural(w.Catches, "catch", "catches"))
	if w.Quiet > 0 {
		parts = append(parts, plural(w.Quiet, "harmless touch noted", "harmless touches noted"))
	}
	if w.ShieldOn {
		parts = append(parts, "NetShield blocked "+plural(w.Blocked, "unwanted site", "unwanted sites"))
	}
	lead := "This week: "
	if w.Catches == 0 && w.Waiting == 0 && w.Healthy == w.Baits && w.Baits > 0 {
		lead = "All quiet this week: "
	}
	body = lead + strings.Join(parts, ", ") + "."
	if w.Waiting > 0 {
		body += " " + plural(w.Waiting, "alert waits", "alerts wait") + " for your answer on the " + pc + "."
	} else if w.Catches > 0 {
		body += " The reports are in ABA on the " + pc + "."
	}
	return title, body
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return num(n) + " " + many
}

// num writes n with thousands separators (1,240).
func num(n int) string {
	s := fmt.Sprint(n)
	if n < 0 {
		return s
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Caught reports whether alert a is a catch, for the summary: a program ABA
// stopped, or rated critical; not a test, a quiet note, or what you said
// was yours. (The app's Home counts the same way.)
func Caught(a *alerts.Alert) bool {
	if a.Test || a.Process == nil || a.Status == alerts.StatusNoted {
		return false
	}
	note := strings.ToLower(a.Note)
	if strings.Contains(note, "trusted this program") || strings.Contains(note, "said it was yours") {
		return false
	}
	return a.Tier == config.TierCritical || a.Did(config.ActionFreeze) || a.Did(config.ActionBlockProgram) ||
		a.Did(config.ActionIsolate) || a.Did(config.ActionKill)
}

// This is the week ending now: from the baits on record (st), the alerts
// (newest first) and the activity log's days (each with its counts).
func This(now time.Time, st *config.State, list []*alerts.Alert, days []activity.Day, shieldOn bool) Week {
	var w Week
	for _, bs := range st.Baits {
		if bs == nil || bs.Status == "retired" {
			continue
		}
		w.Baits++
		if bs.Status == "ok" {
			w.Healthy++
		}
	}
	from := now.Add(-7 * 24 * time.Hour)
	for _, a := range list {
		if a.Time.After(from) && !a.Time.After(now) && Caught(a) {
			w.Catches++
		}
		if len(alerts.Answers(a, st)) > 0 {
			w.Waiting++
		}
	}
	// The last 7 days of counts (today's so far included).
	for _, d := range days {
		w.Quiet += d.Quiet
		w.Blocked += d.Blocked
	}
	w.ShieldOn = shieldOn
	return w
}
