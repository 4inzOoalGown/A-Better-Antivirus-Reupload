package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestWelcomeMarker(t *testing.T) {
	dir := t.TempDir()
	m := filepath.Join(dir, "welcomed")
	if welcomedAt(m) {
		t.Fatal("a fresh install has seen the tour")
	}
	if err := markWelcomed(m, time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if !welcomedAt(m) {
		t.Fatal("the tour comes back after it was seen")
	}
	if b, _ := os.ReadFile(m); string(b) != "2026-11-28T12:00:00Z\n" {
		t.Errorf("marker holds %q", b)
	}
	// seen twice (the tour re-opened from Settings): still fine
	if err := markWelcomed(m, time.Now()); err != nil || !welcomedAt(m) {
		t.Fatal(err)
	}
	// a marker that can't be read is still a marker
	os.Chmod(m, 0)
	defer os.Chmod(m, 0o600)
	if !welcomedAt(m) {
		t.Error("an unreadable marker brings the tour back")
	}
	// a folder that isn't there: the tour shows, and marking says why it can't
	gone := filepath.Join(dir, "missing", "welcomed")
	if welcomedAt(gone) || markWelcomed(gone, time.Now()) == nil {
		t.Error("no folder, but a marker")
	}
}

func TestStillOwed(t *testing.T) {
	owed := []string{"phone", "clipboard", "netshield"}
	if got := stillOwed(owed, []string{"clipboard", "miners", "bogus"}); !slices.Equal(got, []string{"clipboard"}) {
		t.Fatalf("got %v: only what the install left counts", got)
	}
	if got := stillOwed(owed, nil); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}
