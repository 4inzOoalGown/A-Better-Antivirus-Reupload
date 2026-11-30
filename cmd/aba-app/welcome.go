package main

import (
	"os"
	"slices"
	"time"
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
