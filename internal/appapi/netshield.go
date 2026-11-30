package appapi

import (
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// NetShield on the Settings screen (`Settings().netshield`).
type NetShieldView struct {
	Supported bool   `json:"supported"`
	Why       string `json:"why,omitempty"` // why it isn't (when not supported)
	On        bool   `json:"on"`
	// Filtering: the system's lookups go through it now. Problem says why
	// not (lists still downloading, a VPN in charge of DNS...).
	Filtering   bool       `json:"filtering"`
	Problem     string     `json:"problem,omitempty"`
	PausedUntil *time.Time `json:"pausedUntil,omitempty"`
	// Names is how many names the lists that are on block (each once).
	Names    int             `json:"names"`
	Lists    []NetShieldList `json:"lists"`
	Allow    []string        `json:"allow"`
	Today    NetShieldToday  `json:"today"`
	Recent   []NetShieldHit  `json:"recent"` // newest first, at most 50
	Source   string          `json:"source"` // who makes the lists, and their license
	MaxAllow int             `json:"maxAllow"`
}

// NetShieldList is one switch (a category of block lists).
type NetShieldList struct {
	ID           string     `json:"id"` // for Act netshield-list
	Label        string     `json:"label"`
	Says         string     `json:"says"`
	Caveat       string     `json:"caveat,omitempty"`
	Warn         string     `json:"warn,omitempty"` // a few words for next to its switch (the welcome tour)
	On           bool       `json:"on"`
	Recommended  bool       `json:"recommended"`
	Names        int        `json:"names"`             // in the copies on this PC (0: not downloaded)
	Updated      *time.Time `json:"updated,omitempty"` // the oldest of its copies
	Problem      string     `json:"problem,omitempty"` // why the last download wasn't taken
	BlockedToday int        `json:"blockedToday"`
}

// NetShieldToday is today's counts.
type NetShieldToday struct {
	Blocked int `json:"blocked"`
	// Answered: lookups passed on to the PC's DNS servers and answered;
	// AvgMs: how long those took on average.
	Answered int     `json:"answered"`
	AvgMs    float64 `json:"avgMs"`
}

// NetShieldHit is one recent block. Name comes from a lookup some program
// made: plain text only.
type NetShieldHit struct {
	Time     time.Time `json:"time"`
	Name     string    `json:"name"`
	Listed   string    `json:"listed,omitempty"` // the listed name it's under
	Category string    `json:"category"`
	Count    int       `json:"count"`
}

// NetShieldSummary is NetShield on Home (`Snapshot().traps.netshield`).
type NetShieldSummary struct {
	Supported    bool            `json:"supported"`
	On           bool            `json:"on"`
	Filtering    bool            `json:"filtering"`
	Paused       bool            `json:"paused"`
	BlockedToday int             `json:"blockedToday"`
	ByCategory   []CategoryCount `json:"byCategory"` // most first
	Lists        int             `json:"lists"`      // how many are on
}

// CategoryCount is one category's blocks today.
type CategoryCount struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

// ShieldData is what NetShield's models are built from.
type ShieldData struct {
	Supported bool
	Why       string
	Stats     netshield.StatsView
	Index     netshield.Index
	Engaged   bool
}

// LoadShield reads NetShield's files (the data folder: administrators only).
func LoadShield() *ShieldData {
	d := &ShieldData{Supported: netshield.Supported(), Why: netshield.Unsupported(), Index: netshield.LoadIndex()}
	if b, err := os.ReadFile(netshield.StatsFile()); err == nil {
		json.Unmarshal(b, &d.Stats)
	}
	d.Engaged, _ = netshield.Engaged()
	return d
}

func (s *Source) shield() *ShieldData {
	if s.Shield == nil {
		return &ShieldData{Index: netshield.Index{Sources: map[string]netshield.SourceState{}}}
	}
	return s.Shield
}

// statsToday: the counts, when they're today's.
func (s *Source) statsToday() netshield.StatsView {
	v := s.shield().Stats
	if v.Day != s.Now.Format("2006-01-02") {
		v.Blocked, v.BlockedTotal, v.Answered, v.UpstreamAvgMs = map[string]int{}, 0, 0, 0
	}
	if v.Blocked == nil {
		v.Blocked = map[string]int{}
	}
	return v
}

// shieldHealth is the service's own word on NetShield (its health check).
func (s *Source) shieldHealth() (ok bool, detail string, known bool) {
	for _, h := range s.state().Health {
		if h.Name == "NetShield" {
			return h.OK, h.Detail, true
		}
	}
	return false, "", false
}

// NetShield builds NetShield's part of Settings.
func (s *Source) NetShield() NetShieldView {
	cfg, d := s.cfg(), s.shield()
	ns := cfg.NetShield
	out := NetShieldView{Supported: d.Supported, On: ns.On && d.Supported, Lists: []NetShieldList{}, Allow: nonNil(slices.Clone(ns.Allow)),
		Recent: []NetShieldHit{}, Source: "HaGeZi's DNS blocklists (github.com/hagezi/dns-blocklists, GPL-3.0)", MaxAllow: 500}
	if !d.Supported {
		out.Why = d.Why
	}
	if ns.Paused(s.Now) {
		out.PausedUntil = tp(ns.PausedUntil)
	}
	st := s.statsToday()
	out.Today = NetShieldToday{Blocked: st.BlockedTotal, Answered: st.Answered, AvgMs: st.UpstreamAvgMs}
	for _, c := range netshield.Categories {
		l := NetShieldList{ID: c.ID, Label: c.Label, Says: c.Says, Caveat: c.Caveat, Warn: c.Warn, Recommended: c.Recommended,
			On: slices.Contains(ns.Categories, c.ID), BlockedToday: st.Blocked[c.ID]}
		var oldest time.Time
		for _, src := range c.Sources {
			ss := d.Index.Sources[src.ID]
			l.Names += ss.Count
			if !ss.Fetched.IsZero() && (oldest.IsZero() || ss.Fetched.Before(oldest)) {
				oldest = ss.Fetched
			}
			if ss.LastError != "" && l.Problem == "" {
				l.Problem = ss.LastError
			}
		}
		l.Updated = tp(oldest)
		if l.On {
			out.Names += l.Names // (an upper bound: a name on two lists counts twice)
		}
		out.Lists = append(out.Lists, l)
	}
	for i := len(st.Recent) - 1; i >= 0; i-- {
		b := st.Recent[i]
		out.Recent = append(out.Recent, NetShieldHit{Time: b.Time, Name: netshield.SafeName(b.Name), Listed: netshield.SafeName(b.Listed), Category: netshield.SafeName(b.Category), Count: b.Count})
	}
	if out.On {
		ok, detail, known := s.shieldHealth()
		out.Filtering = d.Engaged && (ok || !known)
		if !out.Filtering {
			out.Problem = strings.TrimPrefix(detail, "not filtering: ")
			if out.Problem == "" {
				out.Problem = "starting up: the block lists are downloading"
			}
		}
	}
	return out
}

// netShieldSummary is NetShield's tile on Home.
func (s *Source) netShieldSummary() NetShieldSummary {
	v := s.NetShield()
	out := NetShieldSummary{Supported: v.Supported, On: v.On, Filtering: v.Filtering, Paused: v.PausedUntil != nil,
		BlockedToday: v.Today.Blocked, ByCategory: []CategoryCount{}}
	for _, l := range v.Lists {
		if l.On {
			out.Lists++
		}
		if l.BlockedToday > 0 {
			out.ByCategory = append(out.ByCategory, CategoryCount{ID: l.ID, Label: l.Label, Count: l.BlockedToday})
		}
	}
	sort.SliceStable(out.ByCategory, func(i, j int) bool { return out.ByCategory[i].Count > out.ByCategory[j].Count })
	return out
}

// WhatsNewFacts is NetShield as the "What's new" card needs it (package
// whatsnew): whether it works here, whether it's on, and its lists.
func (v NetShieldView) WhatsNewFacts() *whatsnew.NetShieldFacts {
	f := &whatsnew.NetShieldFacts{Supported: v.Supported, On: v.On}
	for _, l := range v.Lists {
		f.Lists = append(f.Lists, whatsnew.Choice{ID: l.ID, Label: l.Label, On: l.On})
	}
	return f
}
