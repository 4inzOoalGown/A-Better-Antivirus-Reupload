package main

import (
	"os"
	"slices"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// The welcome tour comes up by itself once per install: until a marker in
// the app's admin-only folder says it was seen (paths.AppWelcomedFile;
// uninstalling removes it). Nothing running as the person can write
// there, so nothing can bring the tour back to cover the screen, or keep
// it away.

// welcomedAt reports whether the marker at path is there. Anything that's
// there counts (Lstat: a link is not followed, and an unreadable marker is
// still a marker).
func welcomedAt(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// markWelcomed leaves the marker (the time, for whoever looks).
func markWelcomed(path string, now time.Time) error {
	return os.WriteFile(path, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o600)
}

// stillOwed is what of owed the page says is still left: never anything the
// install didn't leave (the page isn't trusted).
func stillOwed(owed, page []string) []string {
	var out []string
	for _, it := range owed {
		if slices.Contains(page, it) {
			out = append(out, it)
		}
	}
	return out
}

// whatsNewFor is what the "What's new" card shows (package whatsnew), and
// what to count as seen without showing it. Never while the welcome tour is
// owed: the tour shows the app as it is (and once it's done, everything up
// to now counts as seen: see seenAll).
func whatsNewFor(version string, welcome bool, st whatsnew.State, ns *appapi.NetShieldView) (show []whatsnew.Item, pass []string) {
	if welcome {
		return []whatsnew.Item{}, nil
	}
	return whatsnew.Due(version, st, whatsnew.Facts{NetShield: netShieldFacts(ns)})
}

// netShieldFacts is NetShield as the Settings screen sees it (nil: unknown).
func netShieldFacts(v *appapi.NetShieldView) *whatsnew.NetShieldFacts {
	if v == nil {
		return nil
	}
	f := &whatsnew.NetShieldFacts{Supported: v.Supported, On: v.On}
	for _, l := range v.Lists {
		f.Lists = append(f.Lists, whatsnew.Choice{ID: l.ID, Label: l.Label, On: l.On})
	}
	return f
}
