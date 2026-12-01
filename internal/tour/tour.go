// Package tour is what a first install leaves for the ABA app's welcome
// tour to ask.
//
// ABA-Setup.exe asks no questions: it installs with the recommended baits,
// the Balanced response and automatic updates, and leaves the optional
// extras (phone alerts, the clipboard bait, the miner trap, ransomware undo,
// NetShield) off.
// The app asks about them the first time it opens, all but ransomware undo:
// it uses disk space, so it's something each person turns on themselves in
// Settings › Undo, never offered (owner decision 2026-12-01). An install
// from before that whose file still lists "undo" has it dropped (Clean):
// never asked, never owed. What an administrator
// already decided on Setup's command line (/NTFYTOPIC, /CLIPPERS, ...) isn't
// asked again.
//
// The file (paths.TourFile) is there only after a first install that left
// something to ask, and goes once the tour is finished. An install from
// before there was such a file has none: nobody who set ABA up with the old
// questions is asked again.
package tour

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The things the tour can ask, in its order.
const (
	Phone     = "phone"     // phone alerts (optional: nothing is pre-selected)
	Clipboard = "clipboard" // the clipboard bait (recommended: on)
	Miners    = "miners"    // the miner trap (recommended: on, unless you mine)
	NetShield = "netshield" // NetShield (recommended: malware and ads)
	Updates   = "updates"   // automatic updates (on from the install)
)

// Items is every item, in the tour's order.
var Items = []string{Phone, Clipboard, Miners, NetShield, Updates}

type file struct {
	Left []string  `json:"left"`
	At   time.Time `json:"at"`
}

// Clean keeps the known items of left, each once, in the tour's order.
func Clean(left []string) []string {
	out := []string{}
	for _, it := range Items {
		if slices.Contains(left, it) {
			out = append(out, it)
		}
	}
	return out
}

// Asks reports whether left has anything worth a tour. Updates alone
// aren't: they're on from the install, so there's nothing to turn on (the
// tour still shows its step when it asks about something else).
func Asks(left []string) bool {
	for _, it := range Clean(left) {
		if it != Updates {
			return true
		}
	}
	return false
}

// Write leaves what the tour is to ask; with nothing left (see Asks), it
// removes the file.
func Write(left []string) error { return WriteAt(paths.TourFile(), left, time.Now()) }

// WriteAt is Write to path.
func WriteAt(path string, left []string, now time.Time) error {
	left = Clean(left)
	if !Asks(left) {
		return ClearAt(path)
	}
	b, err := json.Marshal(file{Left: left, At: now.UTC()})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Left is what the tour still has to ask (nil: nothing, or no such file).
// A link is not followed, and anything unreadable counts as nothing left:
// the tour is a convenience, never in the way.
func Left() []string { return LeftAt(paths.TourFile()) }

// LeftAt is Left from path.
func LeftAt(path string) []string {
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return nil
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil
	}
	var f file
	if json.Unmarshal(b, &f) != nil {
		return nil
	}
	if l := Clean(f.Left); Asks(l) {
		return l
	}
	return nil
}

// Clear says the tour is finished: nothing is left to ask.
func Clear() error { return ClearAt(paths.TourFile()) }

// ClearAt is Clear for path.
func ClearAt(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
