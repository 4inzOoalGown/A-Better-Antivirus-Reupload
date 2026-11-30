// Package activity keeps ABA's day-by-day counts for the last five weeks:
// how often baits were touched (quietly, by programs ABA trusts or that look
// legitimate, and in ways that made an alert) and how many lookups NetShield
// blocked. The app's "Bait touches, last 30 days" and the weekly phone
// summary are drawn from it.
//
// Counts only: no program, no file, no site, nothing a bait holds. The file
// is in ABA's data folder (administrators only), a few kilobytes at most:
// days older than Keep go, and a file that has grown past maxFile is
// refused when read (and started again).
package activity

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Version of the file.
const Version = 1

// Keep is how many days the log keeps (the chart shows 30; the rest is room
// for a clock that moved and for the weekly summary's week).
const Keep = 35

// maxFile: a file bigger than this isn't ABA's (Keep days of counts are a
// few kilobytes).
const maxFile = 64 << 10

// maxCount caps every count (a runaway program touching a bait in a loop).
const maxCount = 10_000_000

// Day is one day's counts (local time).
type Day struct {
	Date string `json:"date"` // 2006-01-02
	// Quiet: touches by programs ABA trusts (your rules, the system's own
	// scanners) or that looked legitimate: noted, nothing done.
	Quiet int `json:"quiet,omitempty"`
	// Alerts: touches that made an alert, or added to one.
	Alerts int `json:"alerts,omitempty"`
	// Blocked: lookups NetShield blocked.
	Blocked int `json:"blocked,omitempty"`
}

// Touches is the day's bait touches, all of them.
func (d Day) Touches() int { return d.Quiet + d.Alerts }

// Log is the file.
type Log struct {
	Version int `json:"version"`
	// Since is when this log started counting. Quiet touches by trusted
	// programs were only written to the service's log before, so days
	// before it may miss some (see Seeded).
	Since time.Time `json:"since"`
	// Seeded: the days before Since were filled in from the alert history
	// when the log was made (an update from a version without it).
	Seeded bool  `json:"seeded,omitempty"`
	Days   []Day `json:"days"` // oldest first, at most Keep
}

// File is where the log is.
func File() string { return filepath.Join(paths.DataDir(), "activity.json") }

// DayOf is t's day, in t's own time zone (the service counts in local time).
func DayOf(t time.Time) string { return t.Format("2006-01-02") }

// Load reads the log at path (os.ErrNotExist when there's none).
func Load(path string) (*Log, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s is too big to be ABA's (%d bytes or more)", path, maxFile)
	}
	var l Log
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.Version != Version {
		return nil, fmt.Errorf("%s: version %d, not %d", path, l.Version, Version)
	}
	l.tidy(time.Now())
	return &l, nil
}

// Save writes the log to path (administrators only: the data folder is theirs).
func Save(path string, l *Log) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// New is an empty log started at now.
func New(now time.Time) *Log { return &Log{Version: Version, Since: now, Days: []Day{}} }

// Seed is a new log whose days are filled in from the alert history: each
// bait an alert names is a touch on the alert's day (quiet for an alert
// that was noted quietly). Safe tests aren't touches.
func Seed(list []*alerts.Alert, now time.Time) *Log {
	l := New(now)
	oldest := now.AddDate(0, 0, -Keep)
	for _, a := range list {
		if a.Test || a.Time.Before(oldest) || a.Time.After(now) {
			continue
		}
		n := len(a.Baits)
		if n == 0 {
			continue // about ABA itself, not a bait
		}
		if a.Status == alerts.StatusNoted {
			l.Add(a.Time.In(now.Location()), n, 0)
		} else {
			l.Add(a.Time.In(now.Location()), 0, n)
		}
	}
	l.Seeded = true
	return l
}

func (l *Log) day(date string) *Day {
	for i := range l.Days {
		if l.Days[i].Date == date {
			return &l.Days[i]
		}
	}
	l.Days = append(l.Days, Day{Date: date})
	sort.Slice(l.Days, func(i, j int) bool { return l.Days[i].Date < l.Days[j].Date })
	for i := range l.Days {
		if l.Days[i].Date == date {
			return &l.Days[i]
		}
	}
	return nil // (not reached)
}

func add(n, k int) int {
	if k < 0 {
		return n
	}
	if n+k > maxCount {
		return maxCount
	}
	return n + k
}

// Add counts touches on t's day.
func (l *Log) Add(t time.Time, quiet, alerts int) {
	d := l.day(DayOf(t))
	d.Quiet, d.Alerts = add(d.Quiet, quiet), add(d.Alerts, alerts)
	l.tidy(t)
}

// SetBlocked sets the number NetShield blocked on date (its own count for
// the day, which only grows: a smaller one is a restart's).
func (l *Log) SetBlocked(date string, n int, now time.Time) {
	if n <= 0 || len(date) != 10 {
		return
	}
	if _, err := time.Parse("2006-01-02", date); err != nil {
		return
	}
	d := l.day(date)
	if n > d.Blocked {
		d.Blocked = min(n, maxCount)
	}
	l.tidy(now)
}

// tidy drops days older than Keep (and any beyond Keep in all, the oldest
// first: a clock that went far forward and back), and broken entries.
func (l *Log) tidy(now time.Time) {
	cut := DayOf(now.AddDate(0, 0, -(Keep - 1)))
	out := l.Days[:0]
	for _, d := range l.Days {
		if _, err := time.Parse("2006-01-02", d.Date); err != nil || d.Date < cut {
			continue
		}
		d.Quiet, d.Alerts, d.Blocked = max(0, min(d.Quiet, maxCount)), max(0, min(d.Alerts, maxCount)), max(0, min(d.Blocked, maxCount))
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	// one entry per date
	dedup := out[:0]
	for _, d := range out {
		if n := len(dedup); n > 0 && dedup[n-1].Date == d.Date {
			dedup[n-1].Quiet = add(dedup[n-1].Quiet, d.Quiet)
			dedup[n-1].Alerts = add(dedup[n-1].Alerts, d.Alerts)
			dedup[n-1].Blocked = max(dedup[n-1].Blocked, d.Blocked)
			continue
		}
		dedup = append(dedup, d)
	}
	if len(dedup) > Keep {
		dedup = dedup[len(dedup)-Keep:]
	}
	if dedup == nil {
		dedup = []Day{}
	}
	l.Days = dedup
}

// Last is the n days ending with now's, oldest first, with the days that
// have no entry as zeros.
func (l *Log) Last(n int, now time.Time) []Day {
	byDate := map[string]Day{}
	if l != nil {
		for _, d := range l.Days {
			byDate[d.Date] = d
		}
	}
	out := make([]Day, 0, n)
	for i := n - 1; i >= 0; i-- {
		date := DayOf(now.AddDate(0, 0, -i))
		d := byDate[date]
		d.Date = date
		out = append(out, d)
	}
	return out
}

// Recorder is the service's log: counted in memory, written out by Flush
// (every minute or so, and as the service stops).
type Recorder struct {
	mu    sync.Mutex
	path  string
	log   *Log
	dirty bool
	// Errf is told what went wrong reading or writing (nil: nothing).
	Errf func(format string, args ...any)
}

// Open loads the log at path for the service, or makes it: from the alert
// history (list) when there's none yet, and new when the file isn't ABA's.
// errf is told what went wrong reading or writing it (nil: nothing).
func Open(path string, list func() []*alerts.Alert, now time.Time, errf func(format string, args ...any)) *Recorder {
	r := &Recorder{path: path, Errf: errf}
	l, err := Load(path)
	switch {
	case err == nil:
		r.log = l
	case errors.Is(err, os.ErrNotExist):
		var all []*alerts.Alert
		if list != nil {
			all = list()
		}
		r.log, r.dirty = Seed(all, now), true
	default:
		r.log, r.dirty = New(now), true
		r.errf("activity log: %v: starting it again", err)
	}
	return r
}

func (r *Recorder) errf(f string, a ...any) {
	if r.Errf != nil {
		r.Errf(f, a...)
	}
}

// Touch counts one bait touch at t: quiet (noted, nothing done) or not.
func (r *Recorder) Touch(t time.Time, quiet bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if quiet {
		r.log.Add(t.Local(), 1, 0)
	} else {
		r.log.Add(t.Local(), 0, 1)
	}
	r.dirty = true
}

// Blocked sets NetShield's count of blocks for date (it only grows).
func (r *Recorder) Blocked(date string, n int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.log.Days {
		if d.Date == date && d.Blocked >= n {
			return
		}
	}
	r.log.SetBlocked(date, n, time.Now())
	r.dirty = true
}

// Flush writes the log if anything changed since it was last written.
func (r *Recorder) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.dirty {
		return
	}
	r.log.tidy(time.Now().Local())
	if err := Save(r.path, r.log); err != nil {
		r.errf("activity log: %v", err)
		return
	}
	r.dirty = false
}

// Snapshot is a copy of the log as it is now.
func (r *Recorder) Snapshot() *Log {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *r.log
	cp.Days = append([]Day{}, r.log.Days...)
	return &cp
}
