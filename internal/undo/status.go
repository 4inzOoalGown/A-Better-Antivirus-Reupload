package undo

import (
	"fmt"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Status is ransomware undo at a glance, from ABA's files alone (no call to
// the system): for `aba undo`, the app, doctor and the health list.
type Status struct {
	Supported  bool              `json:"supported"`
	Why        string            `json:"why,omitempty"` // why it isn't supported
	On         bool              `json:"on"`
	EveryHours int               `json:"everyHours"`
	KeepDays   int               `json:"keepDays"`
	CapPercent int               `json:"capPercent"`
	Copies     int               `json:"copies"`
	Held       int               `json:"held"`
	Newest     time.Time         `json:"newest,omitzero"`
	Oldest     time.Time         `json:"oldest,omitzero"`
	Disks      []config.UndoDisk `json:"disks"`
	LastTry    time.Time         `json:"lastTry,omitzero"`
	LastError  string            `json:"lastError,omitempty"`
	LastSkip   string            `json:"lastSkip,omitempty"`
	Vanished   []config.UndoCopy `json:"vanished,omitempty"`
	// Problem: what's wrong, in a sentence ("" all well). Warn: it's worth a
	// look but isn't broken (no room for a new copy).
	Problem string `json:"problem,omitempty"`
	Warn    string `json:"warn,omitempty"`
	// Notes: worth knowing, nothing wrong (sentences).
	Notes   []string `json:"notes,omitempty"`
	Choices Choices  `json:"choices"`
}

// Choices are the values each setting may take.
type Choices struct {
	EveryHours []int `json:"everyHours"`
	KeepDays   []int `json:"keepDays"`
	CapPercent []int `json:"capPercent"`
}

// StatusOf is the status from the configuration and state.
func StatusOf(sys System, cfg *config.Config, st *config.State, now time.Time) Status {
	return StatusFrom(sys, cfg, st, now)
}

// Supporter says whether copies can be made here (a System does).
type Supporter interface{ Supported() error }

// StatusFrom is StatusOf for anything that says whether it's supported.
func StatusFrom(sys Supporter, cfg *config.Config, st *config.State, now time.Time) Status {
	s := Status{Supported: true, Disks: []config.UndoDisk{},
		Choices: Choices{EveryHours: config.UndoEvery, KeepDays: config.UndoKeep, CapPercent: config.UndoCap}}
	if err := sys.Supported(); err != nil {
		s.Supported, s.Why = false, err.Error()
	}
	if cfg != nil {
		u := cfg.Undo
		p := PolicyOf(u)
		s.On = u.On && s.Supported
		s.EveryHours, s.KeepDays, s.CapPercent = int(u.Every().Hours()), int(u.Keep().Hours()/24), u.Cap()
		_ = p
	}
	if st != nil && st.Undo != nil {
		u := st.Undo
		for _, c := range u.Copies {
			s.Copies++
			if c.Held.After(now) {
				s.Held++
			}
			if c.Created.After(s.Newest) {
				s.Newest = c.Created
			}
			if s.Oldest.IsZero() || c.Created.Before(s.Oldest) {
				s.Oldest = c.Created
			}
		}
		if u.Disks != nil {
			s.Disks = u.Disks
		}
		s.LastTry, s.LastError, s.LastSkip = u.LastTry, u.LastError, u.LastSkip
		for _, v := range u.Vanished {
			if now.Sub(v.Created) < 7*24*time.Hour {
				s.Vanished = append(s.Vanished, v)
			}
		}
	}
	if !s.On {
		return s
	}
	every := time.Duration(s.EveryHours) * time.Hour
	switch {
	case s.LastError != "":
		s.Problem = "the last copy failed: " + s.LastError
	case s.Copies == 0 && !s.LastTry.IsZero() && s.LastSkip != "":
		s.Problem = "no copy yet: " + s.LastSkip
	case s.Copies == 0 && cfg != nil && now.Sub(cfg.Undo.Since()) > time.Hour:
		s.Problem = "it's on, but there's no copy yet"
	case s.Copies > 0 && now.Sub(s.Newest) > 2*every+time.Hour:
		s.Problem = fmt.Sprintf("the newest copy is %s old", ago(now.Sub(s.Newest)))
	}
	if s.Problem == "" && s.LastSkip != "" {
		s.Warn = "the last copy was skipped: " + s.LastSkip
	}
	if s.Problem == "" && s.Warn == "" && len(s.Vanished) > 0 && MaxKeep == 0 {
		// (the alert said so when it happened)
		s.Warn = "some of ABA's copies were deleted by something else"
	}
	if st != nil && st.Undo != nil {
		for _, r := range st.Undo.Storage {
			if r.Theirs {
				s.Notes = append(s.Notes, fmt.Sprintf("Windows' shadow storage limit on %s was changed (to %s) after ABA set it: ABA leaves it as it is", DiskName(r.Volume), Size(r.Set)))
			}
		}
		for _, d := range s.Disks {
			if b := st.Undo.Baselines[strings.ToLower(d.Volume)]; d.Total > 0 && b*100 >= d.Total*int64(s.CapPercent) {
				s.Notes = append(s.Notes, fmt.Sprintf("System Restore and other programs' copies take %s on %s, more than ABA's limit: that limit counts only ABA's own copies", Size(b), DiskName(d.Volume)))
			}
		}
	}
	return s
}

func ago(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}

// Size is a byte count in words.
func Size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%d KB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}
