package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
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

// The welcome tour and "What's new" never come up together: while the tour
// is owed, the card has nothing; NetShield's item follows Settings.
func TestWhatsNewNeverWithTheTour(t *testing.T) {
	ns := &appapi.NetShieldView{Supported: true, Lists: []appapi.NetShieldList{{ID: "malware", Label: "Malware"}, {ID: "ads", Label: "Ads"}}}
	if show, pass := whatsNewFor("v0.11.0", true, whatsnew.State{}, ns); len(show) != 0 || len(pass) != 0 {
		t.Fatalf("with the tour: %v %v", show, pass)
	}
	show, _ := whatsNewFor("v0.11.0", false, whatsnew.State{}, ns)
	if len(show) != 2 || show[1].Action == nil || len(show[1].Action.Choices) != 2 {
		t.Fatalf("updated, NetShield off: %+v", show)
	}
	ns.On = true
	show, pass := whatsNewFor("v0.11.0", false, whatsnew.State{}, ns)
	if len(show) != 1 || show[0].ID != "app" || !slices.Equal(pass, []string{"netshield"}) {
		t.Fatalf("NetShield on already: %+v %v", show, pass)
	}
	if show, _ := whatsNewFor("v0.11.0", false, whatsnew.State{}, nil); len(show) != 1 {
		t.Fatalf("settings unreadable: only what doesn't depend on them, got %d", len(show))
	}
}
