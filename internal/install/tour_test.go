package install

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/tour"
)

func TestTourWords(t *testing.T) {
	for _, c := range []struct {
		left []string
		want string
	}{
		{tour.Items, "phone alerts, the clipboard and miner traps, NetShield and updates"},
		{[]string{"undo"}, ""}, // (an old install's: never asked)
		{[]string{tour.Phone}, "phone alerts"},
		{[]string{tour.Miners, tour.NetShield}, "the miner trap and NetShield"},
		{[]string{tour.Clipboard}, "the clipboard bait"},
		{nil, ""},
	} {
		if got := tourWords(c.left); got != c.want {
			t.Errorf("%v: %q, want %q", c.left, got, c.want)
		}
	}
}

// Without the app nothing asks: the line says what stays off, and never
// updates (they're on from the install).
func TestStayOff(t *testing.T) {
	for _, c := range []struct {
		left []string
		want string
	}{
		{tour.Items, "phone alerts, the clipboard and miner traps and NetShield stay off (turn them on with `aba configure`)"},
		{[]string{tour.NetShield, tour.Updates}, "NetShield stays off (turn it on with `aba configure`)"},
		{[]string{tour.Phone}, "phone alerts stay off (turn them on with `aba configure`)"},
	} {
		if got := stayOff(c.left); got != c.want {
			t.Errorf("%v: %q, want %q", c.left, got, c.want)
		}
	}
}
