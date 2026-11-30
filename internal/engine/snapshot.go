package engine

// A Chromium browser's update snapshot (issue #81).
//
// On the first start after a version update, Chrome, Edge and Brave on a work
// or school PC back up every folder of their data named "Default" or
// "Profile <number>" into Snapshots\<the version they were>, so that they
// can go back to it (see baits.SnapshotCopies). They find those folders by
// listing the data folder, not from their list of profiles, so the fake
// profile is copied too: the genuine browser, started by you, reads its
// Login Data and Web Data. That's no code running inside it, and no alert.
//
// It's told apart by what it leaves: the read is a copy, and the copy is
// there, fresh, in the browser's own snapshot folder, the size of the bait
// (on Windows with its time too: CopyFile keeps it). Each copy explains one
// read: code running inside the browser that reads the fake profile at the
// same moment is a second read, which nothing explains. A stealer that knew
// all this could make such a copy itself; one that knows ABA can as well
// skip the profiles the browser doesn't list. Only a browser that ran as a
// browser can have made it: never one created suspended, started hidden or
// by a program that is itself suspect (see snapshotPlan).

import (
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// snapshotWait is how long ABA waits for the copy to appear after the read
// it explains (the event log usually brings word of the read after the copy
// is made).
const snapshotWait = 3 * time.Second

// snapshotFresh is how far apart the read and the copy's creation may be.
const snapshotFresh = 10 * time.Second

// snapshotRun is how long before the read the snapshot's folder may have
// been made: the browser makes it first, then copies its data, profile after
// profile (a big History file takes a while).
const snapshotRun = 2 * time.Minute

// snapshotPlan reports whether the browser plan p may be one taking its
// update snapshot: one that ran as a browser (not created suspended, not
// started hidden or by a program ABA would stop) and is still running. A
// nil plan (a system that doesn't tell ABA these facts) may.
func snapshotPlan(p *hostPlan) bool {
	if p == nil {
		return true
	}
	if p.gone || p.inst == nil {
		return false
	}
	return !p.inst.CreatedSuspended && len(p.inst.Hidden) == 0 && p.starter != starterUntrusted
}

// snapshotCopy returns the browser's update-snapshot copy of path (a file of
// the fake profile baitID) that explains a read of it at time at, or "" if
// there's none. A copy explains one read only.
func (e *Engine) snapshotCopy(baitID, path string, at time.Time) string {
	s, ok := baits.ByID(baitID)
	e.mu.Lock()
	cfg := e.cfg
	wait := e.snapWait
	e.mu.Unlock()
	if !ok || s.Inside == nil || cfg == nil {
		return ""
	}
	if at.IsZero() {
		at = time.Now()
	}
	deadline := time.Now().Add(wait)
	for {
		c, running := e.matchSnapshot(s, cfg.User, path, at)
		if c != "" {
			return c
		}
		if !running || !time.Now().Before(deadline) {
			// (No snapshot being taken: nothing to wait for.)
			return ""
		}
		time.Sleep(min(200*time.Millisecond, time.Until(deadline)+time.Millisecond))
	}
}

// matchSnapshot looks once for the copy snapshotCopy is after. running: a
// snapshot folder was made around the read, so the copy may yet come.
func (e *Engine) matchSnapshot(s baits.Spec, u config.UserInfo, path string, at time.Time) (copyPath string, running bool) {
	bait, err := os.Lstat(path)
	if err != nil || !bait.Mode().IsRegular() {
		return "", false
	}
	for _, c := range baits.SnapshotCopies(s, u, path) {
		if vi, err := os.Lstat(filepath.Dir(filepath.Dir(c))); err == nil {
			b := born(vi)
			running = running || (!b.IsZero() && at.Sub(b) <= snapshotRun && b.Sub(at) <= snapshotFresh)
		}
		fi, err := os.Lstat(c)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != bait.Size() || os.SameFile(fi, bait) {
			continue
		}
		if runtime.GOOS == "windows" && !fi.ModTime().Equal(bait.ModTime()) {
			continue // Windows' CopyFile keeps the time the original was written
		}
		born := born(fi)
		if born.IsZero() || born.Sub(at) > snapshotFresh || at.Sub(born) > snapshotFresh {
			continue
		}
		key := paths.Key(c) + "|" + born.UTC().Format(time.RFC3339Nano)
		e.mu.Lock()
		if e.snapUsed == nil || len(e.snapUsed) > 1024 {
			e.snapUsed = map[string]bool{}
		}
		used := e.snapUsed[key]
		e.snapUsed[key] = true
		e.mu.Unlock()
		if !used {
			return c, true
		}
	}
	return "", running
}

// snapshotWhy says what the browser did, for ABA's log.
func snapshotWhy(image, path, copyPath string) string {
	return alerts.BrowserName(image) + " copied " + path + " to " + copyPath + ": its own backup of every profile folder on its first start after a version update (work or school PCs), not code running inside it; no alert"
}
