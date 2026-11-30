package undo

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Volumes are the disks the person's folders are on (what copies are made of).
func Volumes(sys System, u config.UserInfo) ([]string, error) {
	roots, _ := Scope(u)
	if len(roots) == 0 {
		return nil, errors.New("ABA doesn't know whose files to protect")
	}
	var out []string
	var firstErr error
	for _, r := range roots {
		v, err := sys.VolumeOf(r)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if !contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, firstErr
	}
	return out, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// Copies is ABA's copies on record.
func Copies() []config.UndoCopy { return ownCopies() }

// ABA's state, read and changed (tests use their own).
var (
	loadState   = config.LoadState
	updateState = config.UpdateState
)

func ownCopies() []config.UndoCopy {
	st, err := loadState()
	if err != nil || st.Undo == nil {
		return nil
	}
	return st.Undo.Copies
}

// update changes the undo part of ABA's state. A write that fails (the file
// held for a moment by a scanner) is tried again: what ABA knows of its own
// copies must not be lost.
func update(fn func(u *config.UndoState)) error {
	return updateErr(func(u *config.UndoState) error { fn(u); return nil })
}

// retryWait is how long a failed write waits, times the try, before the
// next.
var retryWait = 200 * time.Millisecond

// updateErr is update with a change that can refuse (its error: nothing is
// written, and it isn't tried again).
func updateErr(fn func(u *config.UndoState) error) error {
	var err error
	for try := 0; try < 5; try++ {
		if try > 0 {
			time.Sleep(time.Duration(try) * retryWait)
		}
		var refused error
		err = updateState(func(st *config.State) error {
			if st.Undo == nil {
				st.Undo = &config.UndoState{}
			}
			refused = fn(st.Undo)
			return refused
		})
		if err == nil || refused != nil {
			return err
		}
	}
	return err
}

// Take makes a copy of each of the person's disks that has room for one,
// and records it as ABA's. why is for the log ("scheduled", "after a catch").
func Take(sys System, cfg *config.Config, now time.Time) (made []Copy, skipped []string, err error) {
	if err := sys.Supported(); err != nil {
		return nil, nil, err
	}
	vols, err := Volumes(sys, cfg.User)
	if err != nil {
		return nil, nil, err
	}
	p := PolicyOf(cfg.Undo)
	var errs []string
	own := ownCopies()
	for _, v := range vols {
		sp, err := sys.Space(v)
		if err != nil && sp.Total == 0 {
			errs = append(errs, err.Error())
			continue
		}
		n := 0
		for _, c := range own {
			if strings.EqualFold(c.Volume, v) {
				n++
			}
		}
		if n >= p.MaxCopies {
			// (Windows keeps 64 a disk and drops the oldest past that,
			// System Restore points too: ABA stays well under.)
			skipped = append(skipped, fmt.Sprintf("ABA already has %d copies of this disk", n))
			continue
		}
		if n == 0 {
			// What everyone else's copies take now: ABA's cap counts the rest.
			setBaseline(v, sp.Used)
		}
		sp.Others = baseline(v)
		if why := Room(p, sp); why != "" {
			skipped = append(skipped, why)
			continue
		}
		// The shadow storage limit (Windows): see FitLimit. There may be no
		// shadow storage yet: Windows makes it at the first copy, and it's
		// fitted right after.
		want := sp.Total / 100 * int64(p.CapPercent)
		noStorage := sp.Known && sp.Max == 0
		if !noStorage {
			if err := fitLimit(sys, v, sp, want, false); err != nil {
				errs = append(errs, "setting the space limit: "+err.Error())
				continue
			}
		}
		c, err := sys.Create(v)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if noStorage {
			if sp2, err := sys.Space(v); err == nil {
				fitLimit(sys, v, sp2, want, true)
			}
		}
		c.Ours, c.Kind = true, "ABA"
		Logf("ransomware undo: made %s (%s)", c.ID, c.Created.Local().Format(time.DateTime))
		note("made", config.UndoCopy{ID: c.ID, Volume: c.Volume, Device: c.Device, Created: c.Created})
		if err := update(func(u *config.UndoState) {
			u.Copies = append(u.Copies, config.UndoCopy{ID: c.ID, Volume: c.Volume, Device: c.Device, Created: c.Created})
		}); err != nil {
			// Unrecorded, it would never be deleted: delete it now.
			sys.Delete(c)
			errs = append(errs, "recording it: "+err.Error())
			continue
		}
		made = append(made, c)
	}
	update(func(u *config.UndoState) {
		u.LastTry = now
		u.LastError = strings.Join(errs, "; ")
		u.LastSkip = strings.Join(skipped, "; ")
	})
	NoteDisks(sys, cfg)
	if len(errs) > 0 {
		return made, skipped, errors.New(strings.Join(errs, "; "))
	}
	return made, skipped, nil
}

// baseline is what others' copies took on volume when ABA had none there.
func baseline(v string) int64 {
	if st, err := loadState(); err == nil && st.Undo != nil {
		return st.Undo.Baselines[strings.ToLower(v)]
	}
	return 0
}

func setBaseline(v string, used int64) {
	update(func(u *config.UndoState) {
		if u.Baselines == nil {
			u.Baselines = map[string]int64{}
		}
		u.Baselines[strings.ToLower(v)] = used
	})
}

// NoteDisks records each of the person's disks' room (for the app and
// `aba undo`, which read it from ABA's state).
func NoteDisks(sys System, cfg *config.Config) {
	vols, err := Volumes(sys, cfg.User)
	if err != nil {
		return
	}
	var disks []config.UndoDisk
	for _, v := range vols {
		sp, err := sys.Space(v)
		if err != nil && sp.Total == 0 {
			continue
		}
		disks = append(disks, config.UndoDisk{Volume: v, Total: sp.Total, Free: sp.Free, Known: sp.Known, Used: sp.Used, Max: sp.Max, At: time.Now()})
	}
	update(func(u *config.UndoState) { u.Disks = disks })
}

// FitLimit is what Windows' shadow storage maximum should become for ABA's
// cap (want bytes: ABA's own share), given the space now and ABA's record of
// it (rec, nil: the first look). All shadow copies of a disk, System
// Restore's too, share that one maximum, and when it's full Windows deletes
// the oldest, whoever's they are. So ABA never makes it smaller than what
// the person, System Restore or Windows had set:
//
//   - first look, a maximum there already (System Restore's, or one an
//     administrator set): raised by ABA's cap, so ABA's copies get their
//     own room on top and never push System Restore's points out; what it
//     was is remembered (put back when undo is off and ABA's copies are
//     gone, or at uninstall);
//   - unlimited (or half the disk or more): left alone, and remembered as
//     it is. ABA's own share is still kept under its cap by ABA letting go
//     of its oldest copies (Prune);
//   - none before ABA's first copy (Windows makes one then, with its own
//     default: rec.Created): ABA's, so it's set to the cap;
//   - after that it follows the cap (Before plus the cap, or the cap where
//     ABA created it), up at once, down only while what the copies hold
//     now is well under the new maximum (a resize below the used space
//     makes Windows delete copies at once, System Restore's too); until
//     then it stays as it is and the next check tries again;
//   - one someone changed since ABA set it or looked (an administrator in
//     System Protection) is theirs: ABA marks it so and never changes it
//     again.
//
// change false: leave it; newRec is the record to keep.
func FitLimit(rec *config.UndoStorage, sp Space, want int64) (target int64, change bool, newRec *config.UndoStorage) {
	if !sp.Known || sp.Max == 0 || want <= 0 {
		return 0, false, rec
	}
	if rec == nil {
		if huge(sp.Max, sp.Total) {
			return 0, false, &config.UndoStorage{Before: sp.Max, Set: sp.Max}
		}
		target = sp.Max + want
		return target, true, &config.UndoStorage{Before: sp.Max, Set: target}
	}
	if rec.Theirs {
		return 0, false, rec
	}
	if rec.Set != sp.Max {
		nr := *rec
		nr.Theirs, nr.Set = true, sp.Max
		return 0, false, &nr
	}
	if !rec.Created && huge(rec.Before, sp.Total) {
		return 0, false, rec
	}
	target = want
	if !rec.Created {
		target = rec.Before + want
	}
	if (sp.Max == Unlimited || target < sp.Max) && sp.Used+shrinkMargin(sp.Total) > target {
		return 0, false, rec // would (nearly) delete copies: as it is, for now
	}
	if target == sp.Max {
		return 0, false, rec
	}
	nr := *rec
	nr.Set = target
	return target, true, &nr
}

// huge: a maximum ABA leaves alone, unlimited or half the disk or more
// (there's room for ABA's copies, and raising it further means nothing).
func huge(max, total int64) bool {
	return max == Unlimited || (total > 0 && max >= total/2)
}

// shrinkMargin is how far under a lowered maximum what the copies hold must
// be (half a percent of the disk): they grow as files change, and Windows
// deletes copies the moment they don't fit.
func shrinkMargin(total int64) int64 { return total / 200 }

// LimitBack says whether a maximum ABA changed can go back to what it was
// (ok), and if not, why (ErrStorageGrew: the copies hold too much for it,
// with the same margin a lowered maximum needs, so Windows would delete
// some, System Restore's too; nil: nothing to put back, or someone changed
// it since: theirs). The caller makes sure none of ABA's copies are left on
// that disk first (PutLimitsBack).
func LimitBack(rec config.UndoStorage, sp Space) (ok bool, why error) {
	switch {
	case rec.Created || rec.Theirs || rec.Set == rec.Before || !sp.Known || sp.Max != rec.Set:
		return false, nil
	case rec.Before != Unlimited && sp.Used+shrinkMargin(sp.Total) > rec.Before:
		return false, ErrStorageGrew
	}
	return true, nil
}

// fitLimit applies FitLimit to volume and records it. created: there was
// no shadow storage before ABA's first copy.
//
// The record is read, decided on and saved in one go, before the limit is
// changed: if ABA's state can't be read (a scanner holding the file) or
// saved, nothing changes. Taking an unreadable record for a first look
// would make the limit ABA set its "before", lose the person's own for
// good, and raise it again at every check. If Windows then refuses the
// change, the record goes back as it was.
func fitLimit(sys System, v string, sp Space, want int64, created bool) error {
	var (
		old, nr *config.UndoStorage
		target  int64
		change  bool
	)
	err := updateErr(func(u *config.UndoState) error {
		old, nr, target, change = nil, nil, 0, false
		for i := range u.Storage {
			if strings.EqualFold(u.Storage[i].Volume, v) {
				r := u.Storage[i]
				old = &r
			}
		}
		rec := old
		if created && rec == nil {
			rec = &config.UndoStorage{Volume: v, Created: true, Set: sp.Max}
		}
		target, change, nr = FitLimit(rec, sp, want)
		if nr != nil {
			c := *nr
			c.Volume = v
			nr = &c
		}
		if nr != nil && rec != nil && nr.Theirs && !rec.Theirs {
			Logf("ransomware undo: someone changed the shadow storage limit of %s to %s: ABA leaves it as it is", v, Size(sp.Max))
		}
		u.Storage = withStorage(u.Storage, v, nr)
		return nil
	})
	if err != nil {
		return fmt.Errorf("ABA's state: %w (the limit is left as it is)", err)
	}
	if !change {
		return nil
	}
	if err := sys.Resize(v, target); err != nil {
		update(func(u *config.UndoState) { u.Storage = withStorage(u.Storage, v, old) })
		return err
	}
	Logf("ransomware undo: shadow storage of %s: at most %s (was %s)", v, Size(target), Size(sp.Max))
	return nil
}

// withStorage is list with volume's record replaced by rec (nil: none).
func withStorage(list []config.UndoStorage, volume string, rec *config.UndoStorage) []config.UndoStorage {
	var keep []config.UndoStorage
	for _, s := range list {
		if !strings.EqualFold(s.Volume, volume) {
			keep = append(keep, s)
		}
	}
	if rec != nil {
		keep = append(keep, *rec)
	}
	return keep
}

// Due reports whether a scheduled copy is due on any of the person's disks.
func DueNow(sys System, cfg *config.Config, now time.Time) bool {
	vols, err := Volumes(sys, cfg.User)
	if err != nil {
		return false
	}
	p := PolicyOf(cfg.Undo)
	own := ownCopies()
	for _, v := range vols {
		if Due(p, own, v, now) {
			return true
		}
	}
	return false
}

// Refit fits each disk's shadow storage limit to the cap now (after the
// setting changed; the service does it at every check).
func Refit(sys System, cfg *config.Config) error {
	vols, err := Volumes(sys, cfg.User)
	if err != nil {
		return err
	}
	p := PolicyOf(cfg.Undo)
	var errs []string
	for _, v := range vols {
		sp, err := sys.Space(v)
		if err != nil {
			continue
		}
		if err := fitLimit(sys, v, sp, sp.Total/100*int64(p.CapPercent), false); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// PruneNow deletes the copies Prune picks, and forgets copies that are gone.
// While undo is off, ABA's copies are only let go of as they age out (and
// the limit isn't fitted any more).
func PruneNow(sys System, cfg *config.Config, now time.Time) ([]Drop, error) {
	if cfg.Undo.On {
		Refit(sys, cfg)
	}
	p := PolicyOf(cfg.Undo)
	own := ownCopies()
	vols := map[string]bool{}
	for _, c := range own {
		vols[c.Volume] = true
	}
	var done []Drop
	var errs []string
	for v := range vols {
		sp, _ := sys.Space(v)
		sp.Others = baseline(v)
		for _, d := range Prune(p, own, v, sp, now) {
			forget(d.Copy.ID)
			if err := sys.Delete(copyOf(d.Copy)); err != nil {
				errs = append(errs, err.Error())
				update(func(u *config.UndoState) { u.Copies = append(u.Copies, d.Copy) })
				continue
			}
			note("deleted", d.Copy)
			done = append(done, d)
		}
	}
	if len(errs) > 0 {
		return done, errors.New(strings.Join(errs, "; "))
	}
	return done, nil
}

func copyOf(c config.UndoCopy) Copy {
	return Copy{ID: c.ID, Volume: c.Volume, Device: c.Device, Created: c.Created, Ours: true, Kind: "ABA"}
}

// Logf, when set, hears what happens to ABA's copies (the service's log).
var Logf = func(format string, args ...any) {}

func forget(ids ...string) error {
	Logf("ransomware undo: off ABA's record: %s", strings.Join(ids, ", "))
	return update(func(u *config.UndoState) {
		var keep []config.UndoCopy
		for _, c := range u.Copies {
			drop := false
			for _, id := range ids {
				drop = drop || strings.EqualFold(c.ID, id)
			}
			if !drop {
				keep = append(keep, c)
			}
		}
		u.Copies = keep
	})
}

// Vanished is ABA's copies that no longer exist (looked for cheaply), now
// forgotten. evicted: Windows dropped them itself to make room (the oldest
// went while the storage was full or the disk low), which is no alarm.
func Vanished(sys System, cfg *config.Config) (gone []config.UndoCopy, evicted bool) {
	own := ownCopies()
	for _, c := range own {
		if sys.Gone(copyOf(c)) {
			gone = append(gone, c)
		}
	}
	if len(gone) == 0 {
		return nil, false
	}
	// Asked properly (the cheap look can be wrong): only what the system
	// no longer lists is gone.
	listed := map[string]bool{}
	vols := map[string]bool{}
	for _, g := range gone {
		vols[g.Volume] = true
	}
	for v := range vols {
		cs, err := sys.List(v)
		if err != nil {
			return nil, false
		}
		for _, c := range cs {
			listed[strings.ToLower(c.ID)] = true
		}
	}
	var really []config.UndoCopy
	for _, g := range gone {
		if !listed[strings.ToLower(g.ID)] {
			really = append(really, g)
		}
	}
	gone = really
	if len(gone) == 0 {
		return nil, false
	}
	// The oldest ones only, while there was little room: Windows (or macOS)
	// making room. Anything else (the newest, or all at once) is someone.
	sort.Slice(own, func(i, j int) bool { return own[i].Created.Before(own[j].Created) })
	oldest := true
	for i, c := range own {
		isGone := false
		for _, g := range gone {
			isGone = isGone || g.ID == c.ID
		}
		if isGone != (i < len(gone)) {
			oldest = false
		}
	}
	tight := false
	if len(own) > len(gone) {
		p := PolicyOf(cfg.Undo)
		sp, err := sys.Space(gone[0].Volume)
		if err == nil && sp.Total > 0 {
			tight = sp.Free*100 < sp.Total*int64(p.FloorPercent+5) || sp.Known && sp.Max > 0 && sp.Used*100 > sp.Max*85
		}
	}
	// Windows' own record says it dropped copies since the first of these
	// was made (the storage couldn't grow on a full disk, a feature update):
	// that's no alarm either.
	since := gone[0].Created
	for _, g := range gone {
		if g.Created.Before(since) {
			since = g.Created
		}
	}
	evicted = oldest && len(own) > len(gone) && (tight || MaxKeep > 0) || sys.Evicted(since)
	ids := make([]string, len(gone))
	for i, g := range gone {
		ids[i] = g.ID
	}
	Logf("ransomware undo: gone from the system: %s", strings.Join(ids, ", "))
	for _, g := range gone {
		note("gone", g)
	}
	// Forgotten and noted in one write; each is told about once.
	var news []config.UndoCopy
	update(func(u *config.UndoState) {
		var keep []config.UndoCopy
		for _, c := range u.Copies {
			if !slices.ContainsFunc(ids, func(id string) bool { return strings.EqualFold(id, c.ID) }) {
				keep = append(keep, c)
			}
		}
		u.Copies = keep
		news = nil
		for _, g := range gone {
			if !slices.ContainsFunc(u.Vanished, func(v config.UndoCopy) bool { return strings.EqualFold(v.ID, g.ID) }) {
				news = append(news, g)
			}
		}
		if !evicted {
			u.Vanished = append(u.Vanished, news...)
			if len(u.Vanished) > 64 {
				u.Vanished = u.Vanished[len(u.Vanished)-64:]
			}
		}
	})
	return news, evicted
}

// HoldCopies keeps the copy a catch's restore would use on each disk (see
// Hold): ABA's newest from before it started.
func HoldCopies(a *alerts.Alert, now time.Time) {
	from, _, _, _ := Window(a, now)
	update(func(u *config.UndoState) { u.Copies = Hold(u.Copies, from, a.ID, now.Add(HoldFor)) })
}

// ReleaseFor lets go of the copies held for alertID.
func ReleaseFor(alertID string) {
	update(func(u *config.UndoState) { u.Copies = Release(u.Copies, alertID) })
}

// Off is undo turned off (from the app, `aba undo off`, Setup's /UNDO=0):
// no new copies, and ABA's copies stay until they're older than "keep",
// when the service lets them go (so something that turns undo off can't
// take the copies with it). The shadow storage limits stay as they are
// while those copies are there (putting them back now would leave ABA's
// copies to push System Restore's points out): the service puts them back
// once ABA's last copy is gone. It says what it did, in lines.
func Off(sys System) []string {
	n := len(ownCopies())
	var lines []string
	if n > 0 {
		left := fmt.Sprintf("ABA's %d copies stay until they age out", n)
		if n == 1 {
			left = "ABA's copy stays until it ages out"
		}
		lines = append([]string{left}, lines...)
	}
	return lines
}

// PutLimitsBack puts each shadow storage limit ABA changed back as it was,
// on each disk where none of ABA's copies are left and Windows wouldn't
// have to delete copies to fit (see LimitBack); the records of those it
// can't are kept for later (the service tries again while undo is off).
func PutLimitsBack(sys System) []string {
	st, err := loadState()
	if err != nil || st.Undo == nil || len(st.Undo.Storage) == 0 {
		return nil
	}
	var lines []string
	var keep []config.UndoStorage
	mine := map[string]bool{}
	for _, c := range st.Undo.Copies {
		mine[strings.ToLower(c.Volume)] = true
	}
	for _, s := range st.Undo.Storage {
		if mine[strings.ToLower(s.Volume)] {
			keep = append(keep, s) // ABA's copies are still there: when they're gone
			continue
		}
		sp, err := sys.Space(s.Volume)
		switch ok, why := LimitBack(s, sp); {
		case err != nil:
			keep = append(keep, s)
		case !ok && why != nil:
			keep = append(keep, s)
			lines = append(lines, "Windows' shadow storage limit "+why.Error())
		case !ok:
			// nothing to put back (ABA left it alone, or it's someone else's now)
		default:
			if err := sys.Resize(s.Volume, s.Before); err != nil {
				keep = append(keep, s)
				continue
			}
			Logf("ransomware undo: shadow storage limit of %s back to %s", s.Volume, Size(s.Before))
			lines = append(lines, "put Windows' shadow storage limit back as it was")
		}
	}
	update(func(u *config.UndoState) { u.Storage = keep })
	return lines
}

// TurnOff deletes all of ABA's copies and puts the shadow storage limits
// back (where nobody else has come to rely on them since). It says what it
// did, in lines.
func TurnOff(sys System) ([]string, error) {
	var lines, errs []string
	st, err := loadState()
	if err != nil {
		return nil, err
	}
	// Any copy only the journal still knows is ABA's goes too.
	if Reconcile(sys) != nil {
		if st, err = loadState(); err != nil {
			return nil, err
		}
	}
	if st.Undo == nil {
		return []string{"there were none"}, nil
	}
	// Off ABA's record first, then deleted: the service's tripwire must
	// never see one of them go while it's still on record as ABA's.
	copies := st.Undo.Copies
	Logf("ransomware undo: turning off, deleting ABA's %d copies", len(copies))
	update(func(u *config.UndoState) { u.Copies = nil })
	n := 0
	var failed []config.UndoCopy
	for _, c := range copies {
		if err := sys.Delete(copyOf(c)); err != nil {
			errs = append(errs, err.Error())
			failed = append(failed, c)
			continue
		}
		note("deleted", c)
		n++
	}
	if len(failed) > 0 {
		update(func(u *config.UndoState) { u.Copies = append(u.Copies, failed...) })
	}
	if n > 0 {
		lines = append(lines, fmt.Sprintf("deleted ABA's %d cop%s", n, plural(n, "y", "ies")))
	}
	lines = append(lines, PutLimitsBack(sys)...)
	if len(lines) == 0 {
		lines = append(lines, "there were none")
	}
	if cfg, err := config.LoadConfig(); err == nil {
		NoteDisks(sys, cfg)
	}
	if len(errs) > 0 {
		return lines, errors.New(strings.Join(errs, "; "))
	}
	return lines, nil
}

func plural(n int, one, more string) string {
	if n == 1 {
		return one
	}
	return more
}

// All is every copy of the person's disks, ABA's marked as such, newest first.
func All(sys System, u config.UserInfo) ([]Copy, error) {
	vols, err := Volumes(sys, u)
	if err != nil {
		return nil, err
	}
	own := map[string]config.UndoCopy{}
	for _, c := range ownCopies() {
		own[strings.ToLower(c.ID)] = c
	}
	var out []Copy
	for _, v := range vols {
		cs, err := sys.List(v)
		if err != nil {
			return nil, err
		}
		for _, c := range cs {
			if _, ok := own[strings.ToLower(c.ID)]; ok {
				c.Ours, c.Kind = true, "ABA"
			}
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out, nil
}

// Window is when an alert's program ran: from its start to when it was
// stopped. known: ABA knows when it started.
func Window(a *alerts.Alert, now time.Time) (from, to time.Time, stopped, known bool) {
	if a.Autopsy != nil && !a.Autopsy.ProcessStart.IsZero() {
		from, known = a.Autopsy.ProcessStart, true
	}
	if a.Instant {
		to, stopped = a.Time, true
	}
	for _, r := range a.Actions {
		if r.OK && (r.Action == config.ActionFreeze || r.Action == config.ActionKill) && (to.IsZero() || r.Time.Before(to)) {
			to, stopped = r.Time, true
		}
	}
	if !stopped && a.Process != nil && a.Process.Exited {
		// It had finished when ABA looked: nothing of it runs on.
		to, stopped = a.Time, true
		for _, b := range a.Baits {
			if b.Time.After(to) {
				to = b.Time
			}
		}
	}
	if !stopped {
		to = now
	}
	if !known {
		from = a.Time
		for _, b := range a.Baits {
			if !b.Time.IsZero() && b.Time.Before(from) {
				from = b.Time
			}
		}
	}
	return from, to, stopped, known
}

// Ransomware reports whether an alert is a ransomware or wiper catch (it
// went to overwrite or delete baits).
func Ransomware(a *alerts.Alert) bool {
	return !a.Test && (a.Kind == alerts.KindWrite || a.Kind == alerts.KindDelete) && a.Tier == config.TierCritical
}

// Offer reports whether undo has something to say about an alert: a
// critical catch of a program that went at files. Ransomware usually reads
// a file before it rewrites it, so it's mostly caught as a reader (a
// "stealer"): what it changed before that shows only in the preview.
func Offer(a *alerts.Alert) bool {
	if a.Test || a.Tier != config.TierCritical || a.Process == nil {
		return false
	}
	switch a.Kind {
	case alerts.KindRead, alerts.KindWrite, alerts.KindDelete:
		return true
	}
	return false
}

// Choose is the copy to restore volume from: the newest taken before
// "before" (ABA's or the system's). ok false: none.
func Choose(copies []Copy, volume string, before time.Time) (Copy, bool) {
	var best Copy
	ok := false
	for _, c := range copies {
		if strings.EqualFold(c.Volume, volume) && c.Created.Before(before) && (!ok || c.Created.After(best.Created)) {
			best, ok = c, true
		}
	}
	return best, ok
}

// Opened is a plan's copies, open; Close them when done.
type Opened struct {
	Readers map[string]Reader
	Roots   []string
}

func (o *Opened) Close() {
	for _, r := range o.Readers {
		r.Close()
	}
}

// Request is what a plan is asked for.
type Request struct {
	Alert *alerts.Alert // nil: no catch (From must then name a copy)
	From  string        // a copy's ID ("" the automatic choice)
	Only  []string
	Now   time.Time
	// Proc says when a process still running started, and its program
	// (nil, or ok false: unknown).
	Proc func(pid uint32) (start time.Time, image string, ok bool)
}

// PlanFor makes the plan for a request: which copy, which window, which
// files. The copies it opened stay open in the returned Opened (for a
// restore); close them.
func PlanFor(sys System, cfg *config.Config, st *config.State, req Request) (*Plan, *Opened, error) {
	if err := sys.Supported(); err != nil {
		return nil, nil, err
	}
	roots, skip := Scope(cfg.User)
	if len(roots) == 0 {
		return nil, nil, errors.New("ABA doesn't know whose files to protect")
	}
	all, err := All(sys, cfg.User)
	if err != nil {
		return nil, nil, fmt.Errorf("listing the copies: %w", err)
	}
	p := &Plan{}
	var pick func(vol string) (Copy, bool)
	switch {
	case req.From != "":
		var chosen *Copy
		for i := range all {
			if strings.EqualFold(all[i].ID, req.From) || strings.EqualFold(strings.Trim(all[i].ID, "{}"), strings.Trim(req.From, "{}")) {
				chosen = &all[i]
			}
		}
		if chosen == nil {
			return nil, nil, fmt.Errorf("there's no copy %q (see `aba undo list`)", req.From)
		}
		pick = func(vol string) (Copy, bool) { return *chosen, strings.EqualFold(vol, chosen.Volume) }
		if req.Alert == nil {
			p.Manual = true
			p.From, p.To, p.Stopped = chosen.Created, req.Now, true
		}
	case req.Alert == nil:
		return nil, nil, errors.New("say which copy to restore from (--from, see `aba undo list`)")
	}
	knownStart := true
	if req.Alert != nil {
		a := req.Alert
		from, to, stopped, known := Window(a, req.Now)
		// The autopsy's start is the first of everything frozen with it
		// (another copy of the same program, running since long before,
		// counts). The caught process's own start, if it still runs, is
		// closer to when this attack began.
		if req.Proc != nil && a.Process != nil && !a.Process.Exited {
			if t, img, ok := req.Proc(a.Process.PID); ok && !t.IsZero() && !t.After(a.Time) && (from.IsZero() || t.After(from) || !known) &&
				(img == "" || strings.EqualFold(filepath.Base(img), filepath.Base(a.Process.Image))) {
				from, known = t, true
			}
		}
		knownStart = known
		p.Alert, p.Program, p.From, p.To, p.Stopped = a.ID, a.ExeName(), from, to, stopped
		if pick == nil {
			// The newest copy from before it started; if it started before
			// every copy (it ran for long before it struck), the newest from
			// before ABA caught it, and everything since that copy counts.
			pick = func(vol string) (Copy, bool) {
				if c, ok := Choose(all, vol, from); ok {
					return c, true
				}
				c, ok := Choose(all, vol, a.Time)
				if ok {
					knownStart = false
					p.Notes = append(p.Notes, fmt.Sprintf("%s (or another copy of it) was already running before the oldest copy: everything that changed since the copy of %s counts.",
						a.ExeName(), c.Created.Local().Format("Jan 2 15:04")))
				}
				return c, ok
			}
		}
		if !known {
			p.Notes = append(p.Notes, "ABA doesn't know when "+a.ExeName()+" started: everything that changed since the copy, up to when it was stopped, counts.")
		}
		if !stopped {
			p.Notes = append(p.Notes, a.ExeName()+" wasn't stopped: end it first (Kill it), or it can damage the files again.")
		}
	}
	// Each root's copy, chosen up front.
	chosen := map[string]Copy{}
	var failed []string
	for _, root := range roots {
		v, err := sys.VolumeOf(root)
		if err != nil {
			continue
		}
		c, ok := pick(v)
		if !ok {
			failed = append(failed, root)
			continue
		}
		chosen[root] = c
		if !knownStart && c.Created.Before(p.From) {
			p.From = c.Created // everything since that copy counts
		}
	}
	op := &Opened{Readers: map[string]Reader{}, Roots: roots}
	open := func(root string) (Copy, Reader) {
		c, ok := chosen[root]
		if !ok {
			return Copy{}, nil
		}
		if rd := op.Readers[c.ID]; rd != nil {
			return c, rd
		}
		rd, err := sys.Open(c)
		if err != nil {
			p.Notes = append(p.Notes, "Couldn't open the copy from "+c.Created.Local().Format("Jan 2 15:04")+": "+err.Error())
			delete(chosen, root)
			return Copy{}, nil
		}
		op.Readers[c.ID] = rd
		return c, rd
	}
	bait := BaitTest(st)
	prof := filepath.Clean(cfg.User.Profile)
	moved := func(root string) bool { return !strings.EqualFold(filepath.Clean(root), prof) }
	MakePlan(Input{Roots: roots, Person: cfg.User.SID, Moved: moved, Skip: skip, Bait: bait, BaitIDs: BaitIDs(st), BaitPaths: BaitPaths(st), From: p.From, To: p.To, Manual: p.Manual, Only: req.Only, Open: open}, p)
	if len(p.Copies) == 0 {
		op.Close()
		if len(failed) > 0 {
			return p, nil, fmt.Errorf("there's no copy from before %s started (%s): ransomware undo can't bring these files back", p.Program, p.From.Local().Format("Jan 2 15:04"))
		}
		return p, nil, errors.New("no copy could be opened: " + strings.Join(p.Notes, " "))
	}
	if len(failed) > 0 {
		p.Notes = append(p.Notes, "No copy from before it started for: "+strings.Join(failed, ", "))
	}
	p.Notes = slices.Compact(p.Notes)
	return p, op, nil
}

// BaitTest says whether a path is one of ABA's baits (or inside a folder
// ABA made for one).
func BaitTest(st *config.State) func(string) bool {
	files := map[string]bool{}
	var dirs []string
	if st != nil {
		for _, bs := range st.Baits {
			for _, f := range bs.Files {
				files[paths.Key(f.Path)] = true
			}
			dirs = append(dirs, bs.CreatedDirs...)
		}
	}
	return func(p string) bool {
		if files[paths.Key(p)] {
			return true
		}
		for _, d := range dirs {
			if paths.Under(p, d) || paths.Same(p, d) {
				return true
			}
		}
		return false
	}
}

// BaitIDs is the identity of every bait file, and of every bait that was
// moved away (State.FormerFileIDs), found from the folder listings alone:
// nothing is opened. A restore never reads or writes any of them, under
// whatever name it has now.
func BaitIDs(st *config.State) map[string]bool {
	ids := map[string]bool{}
	if st == nil {
		return ids
	}
	for id := range st.FormerFileIDs {
		ids[strings.ToLower(id)] = true
	}
	byDir := map[string][]string{}
	for _, bs := range st.Baits {
		for _, f := range bs.Files {
			byDir[filepath.Dir(f.Path)] = append(byDir[filepath.Dir(f.Path)], filepath.Base(f.Path))
		}
	}
	for dir, names := range byDir {
		ms, err := listDir(dir)
		if err != nil {
			continue
		}
		for _, m := range ms {
			for _, n := range names {
				if m.ID != "" && strings.EqualFold(m.Name, n) {
					ids[m.ID] = true
				}
			}
		}
	}
	return ids
}

// BaitPaths is every bait file's path.
func BaitPaths(st *config.State) []string {
	var out []string
	if st != nil {
		for _, bs := range st.Baits {
			for _, f := range bs.Files {
				out = append(out, f.Path)
			}
		}
	}
	return out
}

// Record writes what a restore did to ABA's data folder (undo/).
func Record(o *Outcome) {
	dir := filepath.Join(paths.DataDir(), "undo")
	if os.MkdirAll(dir, 0o700) != nil {
		return
	}
	name := "restore-" + o.At.Format("20060102-150405") + ".json"
	if o.Alert != "" {
		name = "restore-" + o.Alert + "-" + o.At.Format("20060102-150405") + ".json"
	}
	p := filepath.Join(dir, name)
	b, err := json.MarshalIndent(o, "", "  ")
	if err == nil && os.WriteFile(p, b, 0o600) == nil {
		o.Record = p
	}
}
