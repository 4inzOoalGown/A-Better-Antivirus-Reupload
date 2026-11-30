package service

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The app news is owed at start only for an update from before (no first
// install's mark, nothing said yet) that the app is still to come to.
func TestOweOnStart(t *testing.T) {
	for _, tc := range []struct {
		name    string
		st      config.State
		base    string
		arrives bool
		want    bool
	}{
		{"updated by hand from v0.10.x", config.State{}, "", true, true},
		{"first install (marked)", config.State{}, "v0.11.0", true, false},
		{"first install, list not written yet", config.State{WhatsNewBase: "v0.11.0"}, "", true, false},
		{"already owed", config.State{AppNews: config.AppNewsOwed}, "", true, false},
		{"already shown", config.State{AppNews: config.AppNewsSent}, "", true, false},
		{"install run by hand", config.State{AppNews: config.AppNewsDropped}, "", true, false},
		{"app here already, or left out", config.State{}, "", false, false},
	} {
		st := tc.st
		if got := oweOnStart(&st, tc.base, tc.arrives); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

func TestAppNewsNow(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	fresh := &config.State{AppNews: config.AppNewsOwed, AppNewsSince: now.Add(-time.Hour)}
	old := &config.State{AppNews: config.AppNewsOwed, AppNewsSince: now.Add(-15 * 24 * time.Hour)}
	for _, tc := range []struct {
		name              string
		st                *config.State
		wanted, available bool
		want              string
	}{
		{"ready", fresh, true, true, "show"},
		{"app not here yet", fresh, true, false, "wait"},
		{"left out since (aba-app.off)", fresh, false, true, "drop"},
		{"two weeks without being able to run", old, true, false, "drop"},
		{"late but ready", old, true, true, "show"},
		{"no time on record", &config.State{AppNews: config.AppNewsOwed}, true, false, "wait"},
	} {
		if got := appNewsNow(tc.st, tc.wanted, tc.available, now); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}
