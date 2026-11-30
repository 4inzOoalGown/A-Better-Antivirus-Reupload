package install

import (
	"os"
	"slices"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/tour"
)

// leaveTour leaves what a first install didn't decide for the app's welcome
// tour (package tour), and makes sure the tour comes up when the app first
// opens. Without the app there is nothing to ask it: the file is removed,
// and the extras stay off until `aba configure` turns them on.
func leaveTour(left []string) (string, error) {
	left = tour.Clean(left)
	if !tour.Asks(left) || !appAsks() {
		if err := tour.Clear(); err != nil {
			return "", err
		}
		if !tour.Asks(left) {
			return "nothing left to ask", nil
		}
		return "no ABA app: " + stayOff(left), nil
	}
	if err := tour.Write(left); err != nil {
		return "", err
	}
	// A first install has its welcome tour, even if an earlier install
	// left the marker that it was seen.
	os.Remove(paths.AppWelcomedFile())
	return tourWords(left) + ": the app asks when it opens", nil
}

// stayOff says what stays off without the app: the extras, not updates
// (they're on from the install).
func stayOff(left []string) string {
	off := slices.DeleteFunc(slices.Clone(left), func(it string) bool { return it == tour.Updates })
	w := tourWords(off)
	if len(off) == 1 && !strings.HasSuffix(w, "s") {
		return w + " stays off (turn it on with `aba configure`)"
	}
	return w + " stay off (turn them on with `aba configure`)"
}

// tourWords names what the tour asks, for the install's step line.
func tourWords(left []string) string {
	var w []string
	traps := 0
	for _, it := range left {
		switch it {
		case tour.Phone:
			w = append(w, "phone alerts")
		case tour.Clipboard, tour.Miners:
			traps++
			if traps == 1 {
				w = append(w, "") // filled in below
			}
		case tour.Undo:
			w = append(w, "ransomware undo")
		case tour.NetShield:
			w = append(w, "NetShield")
		case tour.Updates:
			w = append(w, "updates")
		}
	}
	for i, s := range w {
		if s == "" {
			if traps == 2 {
				w[i] = "the clipboard and miner traps"
			} else if containsItem(left, tour.Clipboard) {
				w[i] = "the clipboard bait"
			} else {
				w[i] = "the miner trap"
			}
		}
	}
	switch len(w) {
	case 0:
		return ""
	case 1:
		return w[0]
	}
	return strings.Join(w[:len(w)-1], ", ") + " and " + w[len(w)-1]
}

func containsItem(l []string, it string) bool {
	for _, x := range l {
		if x == it {
			return true
		}
	}
	return false
}
