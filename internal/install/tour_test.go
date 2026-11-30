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
