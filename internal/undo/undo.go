// Package undo is ransomware undo (docs/ransomware-undo.md): the system's own
// point-in-time copies of the disk (Volume Shadow Copies on Windows, APFS
// local snapshots on macOS), taken on a schedule, and after a ransomware
// catch, a plan of which of the person's files the attack changed, and a
// restore that puts them back as they were before it started.
//
// This file and policy.go, plan.go, restore.go are the same everywhere;
// sys_<os>.go is how each system makes, lists, reads and deletes copies.
package undo

import (
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Copy is one point-in-time copy of a volume, ABA's or anyone else's.
type Copy struct {
	ID      string    `json:"id"`               // Windows: the shadow copy's GUID; macOS: the snapshot's date
	Volume  string    `json:"volume"`           // Windows: \\?\Volume{...}\; macOS: /
	Device  string    `json:"device,omitempty"` // Windows: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN
	Created time.Time `json:"created"`
	Ours    bool      `json:"ours"`
	// Kind: who made it, in words ("ABA", "System Restore or another
	// program", "Time Machine").
	Kind string `json:"kind"`
}

// Space is a volume's room, and its copies' share of it.
type Space struct {
	Total int64 `json:"total"`
	Free  int64 `json:"free"`
	// Windows' shadow storage on the volume: what it holds and its maximum
	// (-1 unlimited, 0 there is none). Unknown elsewhere (Known false).
	Known bool  `json:"known"`
	Used  int64 `json:"used"`
	Max   int64 `json:"max"`
	// Others: what of Used isn't ABA's (System Restore's copies, as they
	// were when ABA had none here): ABA's cap counts the rest.
	Others int64 `json:"others,omitempty"`
}

// abaUsed is what ABA's copies take (as near as Windows tells).
func (sp Space) abaUsed() int64 { return max(0, sp.Used-sp.Others) }

// Unlimited is a shadow storage maximum with no limit.
const Unlimited = -1

// System is how a computer makes and reads copies (sys_<os>.go).
type System interface {
	// Supported: nil, or why copies can't be made here.
	Supported() error
	// VolumeOf is the volume a path is on (what copies are made of).
	VolumeOf(path string) (string, error)
	// Create makes a copy of the volume.
	Create(volume string) (Copy, error)
	// List is every copy of the volume there is (Ours is left false: the
	// caller knows which are ABA's).
	List(volume string) ([]Copy, error)
	// Delete deletes a copy. Only ever called for ABA's own.
	Delete(c Copy) error
	// Gone reports, cheaply, whether a copy no longer exists.
	Gone(c Copy) bool
	// Open makes a copy readable: Reader.Path maps a live path to where the
	// copy's version of it is.
	Open(c Copy) (Reader, error)
	// Space is the volume's room and the copies' share of it.
	Space(volume string) (Space, error)
	// Resize sets the volume's shadow storage maximum (Windows; nothing
	// elsewhere). See FitLimit for when.
	Resize(volume string, max int64) error
	// Evicted reports whether the system itself dropped copies since then:
	// Windows' own records of deleting the oldest to make room or when the
	// storage couldn't grow (volsnap events 25, 33, 35, 36), or a feature
	// update (which drops them all).
	Evicted(since time.Time) bool
}

// Reader is an open copy.
type Reader interface {
	// Path is where the copy keeps its version of live (a path on its
	// volume), "" if live isn't on that volume.
	Path(live string) string
	Close() error
}

// ErrStorageGrew: the limit can't go back down without Windows deleting
// someone else's copies (System Restore has used the room since).
var ErrStorageGrew = errors.New("left as it is: putting it back now would make Windows delete shadow copies (System Restore points too) to fit")

// ErrUnsupported is returned where there are no copies to make.
var ErrUnsupported = errors.New("ransomware undo isn't available on this system")

// Policy is the settings in force.
type Policy struct {
	Every        time.Duration
	Keep         time.Duration
	CapPercent   int // the copies may take this much of the disk (Windows' shadow storage)
	FloorPercent int // no new copy while less than this much of the disk is free
	MaxCopies    int // ABA's own copies per volume
	// HoldFor: copies a ransomware catch needs are kept this long.
	HoldFor time.Duration
	// CatchEvery: at most one copy for catches this often.
	CatchEvery time.Duration
}

// Fixed parts of the policy.
const (
	FloorPercent = 10
	MaxCopies    = 32
	HoldFor      = 14 * 24 * time.Hour
	CatchEvery   = time.Hour
	// Grace is added to when an attack was stopped: writes in flight.
	Grace = 10 * time.Second
)

// PolicyOf is the policy for cfg (keep at most MaxKeep on this system).
func PolicyOf(u config.Undo) Policy {
	keep := u.Keep()
	if MaxKeep > 0 && keep > MaxKeep {
		keep = MaxKeep
	}
	return Policy{Every: u.Every(), Keep: keep, CapPercent: u.Cap(), FloorPercent: FloorPercent,
		MaxCopies: MaxCopies, HoldFor: HoldFor, CatchEvery: CatchEvery}
}

// Scope is the folders whose files a restore looks at: the person's user
// folder, minus apps' data (AppData, Library) and the dot-folders at its
// top. Folders of theirs moved elsewhere (a Documents on D:) are added.
func Scope(u config.UserInfo) (roots []string, skip func(path string) bool) {
	prof := filepath.Clean(u.Profile)
	if u.Profile != "" {
		roots = append(roots, prof)
	}
	for _, d := range []string{u.Desktop, u.Documents, u.Downloads} {
		if d == "" {
			continue
		}
		d = filepath.Clean(d)
		if !within(d, prof) {
			roots = append(roots, d)
		}
	}
	skip = func(p string) bool {
		if !within(p, prof) {
			return false
		}
		rel, err := filepath.Rel(prof, p)
		if err != nil || rel == "." {
			return false
		}
		top := strings.SplitN(rel, string(filepath.Separator), 2)[0]
		if strings.HasPrefix(top, ".") {
			return true
		}
		for _, s := range skipTop {
			if strings.EqualFold(top, s) {
				return true
			}
		}
		return false
	}
	return roots, skip
}

// within reports whether p is dir or inside it.
func within(p, dir string) bool {
	if dir == "" || dir == "." {
		return false
	}
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return false
	}
	if caseFolds {
		rel2, err2 := filepath.Rel(strings.ToLower(dir), strings.ToLower(p))
		if err2 == nil {
			rel = rel2
		}
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// key is how names are compared on this system's disks.
func key(name string) string {
	if caseFolds {
		return strings.ToLower(name)
	}
	return name
}

// ErrBusy: another job on ABA's copies is running (a copy being taken, a
// restore).
var ErrBusy = errors.New("ABA is busy with its copies (a copy is being taken, or a restore is running): try again in a minute")
