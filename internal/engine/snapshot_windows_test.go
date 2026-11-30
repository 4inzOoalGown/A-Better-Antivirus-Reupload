package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Issue #81: on a work or school PC, Chrome's first start after a version
// update backs up every "Profile N" folder into User Data\Snapshots\<old
// version>, the fake profile too (chrome/browser/downgrade/snapshot_manager.cc).

var baitWritten = time.Date(2026, 6, 30, 16, 19, 34, 0, time.UTC) // ABA backdates its baits

// plantBait writes the fake profile's file at path as ABA left it.
func plantBait(t *testing.T, path string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(strings.Repeat("SQLite format 3\x00", 64)), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Chtimes(path, baitWritten, baitWritten)
}

// snapshotOf makes Chrome's snapshot copy of bait (as Windows' CopyFile
// does: same bytes, same time of last write, created now) under version,
// and returns its path.
func snapshotOf(t *testing.T, bait, version string) string {
	t.Helper()
	ud := filepath.Dir(filepath.Dir(bait))
	rel, _ := filepath.Rel(ud, bait)
	c := filepath.Join(ud, "Snapshots", version, rel)
	os.MkdirAll(filepath.Dir(c), 0o755)
	b, _ := os.ReadFile(bait)
	if err := os.WriteFile(c, b, 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(bait)
	os.Chtimes(c, fi.ModTime(), fi.ModTime())
	return c
}

// setCreated gives the file or folder at path another creation time.
func setCreated(t *testing.T, path string, at time.Time) {
	t.Helper()
	p, _ := windows.UTF16PtrFromString(path)
	h, err := windows.CreateFile(p, windows.FILE_WRITE_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	ft := windows.NsecToFiletime(at.UnixNano())
	if err := windows.SetFileTime(h, &ft, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// logged records the engine's log lines.
func logged(f *fakeOps) func() string {
	var mu sync.Mutex
	var lines []string
	f.logf = func(format string, a ...any) {
		mu.Lock()
		lines = append(lines, fmt.Sprintf(format, a...))
		mu.Unlock()
	}
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(lines, "\n")
	}
}

// The case in the issue: the Chrome you're using, started by Explorer, reads
// the fake profile's Login Data and Web Data on its first start after an
// update, copying them into its snapshot. No alert, no internet cut.
func TestChromesUpdateSnapshotIsNoAlert(t *testing.T) {
	e, f, bait, _ := browserUser(t, "balanced", 4410, explorerExe, nil)
	f.visible[1000] = true
	e.snapWait = 0
	log := logged(f)
	web := filepath.Join(filepath.Dir(bait), "Web Data")
	plantBait(t, bait)
	plantBait(t, web)
	snapshotOf(t, bait, "158.0.8127.89")
	snapshotOf(t, web, "158.0.8127.89")
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	e.HandleAccess(ev(1000, chromeExe, web, 1))
	if len(f.saved) != 0 || len(f.blocked) != 0 || len(f.suspended) != 0 || len(f.desktop) != 0 {
		t.Fatalf("Chrome's own update snapshot: alerts %v blocked %v suspended %v popups %v", f.saved, f.blocked, f.suspended, f.desktop)
	}
	if l := log(); !strings.Contains(l, `Snapshots\158.0.8127.89\Profile 23\Login Data`) || !strings.Contains(l, "first start after a version update") {
		t.Fatalf("ABA's log should say why it let that read go:\n%s", l)
	}
}

// Chrome started at sign-in to run in the background (no window): the same
// snapshot, and the same answer. (Without it, that Chrome would be frozen
// whole: a browser with no window going through a fake profile.)
func TestSnapshotByABackgroundChrome(t *testing.T) {
	e, f, bait, _ := browserUser(t, "balanced", 4410, explorerExe, func(b *procinfo.BrowserInstance) {
		b.Flags = []string{"--no-startup-window"}
	})
	f.visible[1000] = false
	e.snapWait = 0
	plantBait(t, bait)
	snapshotOf(t, bait, "158.0.8127.89")
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if len(f.saved) != 0 || len(f.suspended) != 0 {
		t.Fatalf("alerts %v suspended %v", f.saved, f.suspended)
	}
}

// One copy explains one read: code inside Chrome reading the fake profile
// while Chrome takes its snapshot is a second read, and that's the alert.
func TestSnapshotCopyExplainsOneRead(t *testing.T) {
	e, f, bait, _ := browserUser(t, "balanced", 4410, explorerExe, nil)
	f.visible[1000] = true
	e.snapWait = 0
	plantBait(t, bait)
	snapshotOf(t, bait, "158.0.8127.89")
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if len(f.saved) != 0 {
		t.Fatalf("the snapshot's own read: %v", f.saved)
	}
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Verdict.KeepRunning || len(f.blocked) != 1 {
		t.Fatalf("a second read of the same file: %+v blocked %v", a, f.blocked)
	}
}

// What doesn't look like the browser's snapshot is an alert as before.
func TestNotASnapshotStillAlerts(t *testing.T) {
	cases := []struct {
		name string
		mod  func(t *testing.T, bait string) string // returns the path to read
		inst func(b *procinfo.BrowserInstance)
	}{
		{"no snapshot", func(t *testing.T, bait string) string { return bait }, nil},
		{"a file the snapshot never copies", func(t *testing.T, bait string) string {
			c := cookiesOf(bait)
			plantBait(t, c)
			snapshotOf(t, c, "158.0.8127.89") // even if something put one there
			return c
		}, nil},
		{"an old copy", func(t *testing.T, bait string) string {
			setCreated(t, snapshotOf(t, bait, "158.0.8127.89"), time.Now().Add(-time.Hour))
			return bait
		}, nil},
		{"another size", func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			os.WriteFile(c, []byte("other"), 0o644)
			os.Chtimes(c, baitWritten, baitWritten)
			return bait
		}, nil},
		{"another time of last write", func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			os.Chtimes(c, time.Now(), time.Now())
			return bait
		}, nil},
		{"not a version's folder", func(t *testing.T, bait string) string {
			snapshotOf(t, bait, "loot")
			return bait
		}, nil},
		{"a hard link to the bait", func(t *testing.T, bait string) string {
			c := snapshotOf(t, bait, "158.0.8127.89")
			os.Remove(c)
			if err := os.Link(bait, c); err != nil {
				t.Skip(err)
			}
			return bait
		}, nil},
		{"Chrome created suspended", func(t *testing.T, bait string) string {
			snapshotOf(t, bait, "158.0.8127.89")
			return bait
		}, suspended},
		{"Chrome started hidden", func(t *testing.T, bait string) string {
			snapshotOf(t, bait, "158.0.8127.89")
			return bait
		}, func(b *procinfo.BrowserInstance) { b.Hidden = []string{"it was told to keep its window hidden"} }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			starter, img := uint32(4410), explorerExe
			if c.inst != nil {
				starter, img = 900, ghostExe
			}
			e, f, bait, _ := browserUser(t, "balanced", starter, img, c.inst)
			f.visible[1000] = true
			e.snapWait = 0
			plantBait(t, bait)
			path := c.mod(t, bait)
			e.HandleAccess(ev(1000, chromeExe, path, 1))
			if a := only(f); a == nil || a.Tier != config.TierCritical || !a.Verdict.Host {
				t.Fatalf("%s: %+v", c.name, a)
			}
		})
	}
}

// The copy may only be made a moment after word of the read comes (macOS
// and Linux tell ABA of the open itself): while a snapshot is being taken
// (its folder is there, new), ABA waits for it a little.
func TestSnapshotCopyMadeJustAfter(t *testing.T) {
	e, f, bait, _ := browserUser(t, "balanced", 4410, explorerExe, nil)
	f.visible[1000] = true
	e.snapWait = 3 * time.Second
	plantBait(t, bait)
	os.MkdirAll(filepath.Join(filepath.Dir(filepath.Dir(bait)), "Snapshots", "158.0.8127.89", "Profile 23"), 0o755)
	go func() {
		time.Sleep(400 * time.Millisecond)
		snapshotOf(t, bait, "158.0.8127.89")
	}()
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if len(f.saved) != 0 {
		t.Fatalf("alerts %v", f.saved)
	}
}

// With no snapshot being taken, nothing is waited for: the alert about
// code inside the browser comes as soon as it did before.
func TestNoSnapshotNoWait(t *testing.T) {
	e, f, bait, _ := browserUser(t, "balanced", 4410, explorerExe, nil)
	f.visible[1000] = true
	e.snapWait = 3 * time.Second
	plantBait(t, bait)
	old := filepath.Join(filepath.Dir(filepath.Dir(bait)), "Snapshots", "157.0.8103.81")
	os.MkdirAll(old, 0o755)
	setCreated(t, old, time.Now().Add(-24*time.Hour)) // last month's snapshot
	t0 := time.Now()
	e.HandleAccess(ev(1000, chromeExe, bait, 1))
	if a := only(f); a == nil || a.Tier != config.TierCritical {
		t.Fatalf("alert: %+v", a)
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Fatalf("waited %v for a snapshot nobody is taking", d)
	}
}
