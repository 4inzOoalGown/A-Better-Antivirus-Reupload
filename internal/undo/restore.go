package undo

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Done is what happened to one file.
type Done struct {
	Path string `json:"path"`
	// As: where it was put back, when not its own name (something new was
	// in its place). Kept: where the version that was there went.
	As   string `json:"as,omitempty"`
	Kept string `json:"kept,omitempty"`
	Err  string `json:"error,omitempty"`
}

// Outcome is what a restore did.
type Outcome struct {
	Alert    string    `json:"alert,omitempty"`
	At       time.Time `json:"at"`
	Restored []Done    `json:"restored"`
	Failed   []Done    `json:"failed"`
	Bytes    int64     `json:"bytes"`
	Record   string    `json:"record,omitempty"` // the file this was written to
}

// Env is what a restore needs besides the plan.
type Env struct {
	// Readers: each copy the plan uses, opened (by copy ID).
	Readers map[string]Reader
	Bait    func(path string) bool
	// Person: whose files they are (a Windows SID, a Unix uid): restored
	// files and folders are theirs.
	Person string
	// Unsure: also restore the files that changed while it ran without
	// looking encrypted.
	Unsure bool
	// FloorPercent: the restore needs this much of each disk free after it,
	// and stops if it falls below (0: FloorPercent).
	FloorPercent int
	// Progress, if set, hears about each file.
	Progress func(done, total int)
}

// freeSpace is diskFree (tests replace it: this Mac's own disk may be full).
var freeSpace = diskFree

// ErrNoRoom: the disk would be nearly full (damaged files are kept, so a
// restore needs room for what it brings back).
var ErrNoRoom = errors.New("not enough room on the disk: a restore keeps the damaged files, so it needs room for the restored ones too")

// Restore puts back what the plan says, never over anything it didn't
// expect to find (see docs/ransomware-undo.md, "Conflicts"). Each folder it
// writes in is opened without following a junction or link at it, must be
// the person's where it's outside their profile, and must be the very
// folder the plan looked at (its identity, p.Roots).
func Restore(p *Plan, env Env) Outcome {
	out := Outcome{Alert: p.Alert, At: time.Now(), Restored: []Done{}, Failed: []Done{}}
	items := append([]Item(nil), p.Restore...)
	if env.Unsure {
		items = append(items, p.Unsure...)
	}
	keptAs := "damaged copy"
	if p.Manual {
		keptAs = "before undo"
	}
	floor := env.FloorPercent
	if floor <= 0 {
		floor = FloorPercent
	}
	fail := func(it Item, err error) { out.Failed = append(out.Failed, Done{Path: it.Path, Err: err.Error()}) }
	// Room first: what comes back, plus the floor, on each disk.
	need := map[string]int64{}
	for _, it := range items {
		if ri, ok := p.rootFor(it.Path); ok {
			need[ri.Path] += it.Size
		}
	}
	for root, n := range need {
		if free, total, err := freeSpace(root); err == nil && free-n < total/100*int64(floor) {
			for _, it := range items {
				fail(it, ErrNoRoom)
			}
			return out
		}
	}
	roots := map[string]*os.Root{}
	srcs := map[string]*os.Root{}
	bad := map[string]error{}
	defer func() {
		for _, r := range roots {
			r.Close()
		}
		for _, r := range srcs {
			r.Close()
		}
	}()
	for i, it := range items {
		if env.Progress != nil {
			env.Progress(i, len(items))
		}
		d := Done{Path: it.Path}
		err := func() error {
			if env.Bait != nil && env.Bait(it.Path) {
				return errors.New("it's one of ABA's baits")
			}
			ri, ok := p.rootFor(it.Path)
			if !ok {
				return errors.New("it's outside the folders ABA restores")
			}
			if err := bad[ri.Path]; err != nil {
				return err
			}
			r := roots[ri.Path]
			if r == nil {
				var err error
				if r, err = openRoot(ri, env.Person); err != nil {
					bad[ri.Path] = err
					return err
				}
				roots[ri.Path] = r
			}
			if free, total, err := freeSpace(ri.Path); err == nil && free-it.Size < total/100*int64(floor) {
				return ErrNoRoom
			}
			rd := env.Readers[it.Copy]
			if rd == nil {
				return errors.New("its copy isn't open")
			}
			rel, err := filepath.Rel(ri.Path, it.Path)
			if err != nil {
				return err
			}
			// The copy's side, rooted too (it can't change, but nothing
			// in it is followed out of it either).
			sk := it.Copy + "|" + ri.Path
			src := srcs[sk]
			if src == nil {
				if src, err = os.OpenRoot(rd.Path(ri.Path)); err != nil {
					return fmt.Errorf("opening the copy: %w", err)
				}
				srcs[sk] = src
			}
			n, err := restoreOne(r, src, rel, it, keptAs, env.Person, &d)
			out.Bytes += n
			return err
		}()
		if err != nil {
			d.Err = err.Error()
			out.Failed = append(out.Failed, d)
		} else {
			out.Restored = append(out.Restored, d)
		}
	}
	if env.Progress != nil {
		env.Progress(len(items), len(items))
	}
	return out
}

// RootInfo is a folder a plan looked in: its identity then, and whether
// it's a folder of the person's outside their profile (moved).
type RootInfo struct {
	Path  string `json:"path"`
	ID    string `json:"id"`
	Moved bool   `json:"moved,omitempty"`
}

// rootFor is the root path is in (the longest).
func (p *Plan) rootFor(path string) (RootInfo, bool) {
	var best RootInfo
	for _, r := range p.Roots {
		if within(path, r.Path) && len(r.Path) > len(best.Path) {
			best = r
		}
	}
	return best, best.Path != ""
}

// openRoot opens a restore root safely (see Restore).
func openRoot(ri RootInfo, person string) (*os.Root, error) {
	id, err := checkRoot(ri.Path, person, ri.Moved)
	if err != nil {
		return nil, err
	}
	if id != ri.ID {
		return nil, fmt.Errorf("%s %w", ri.Path, ErrRootMoved)
	}
	r, err := os.OpenRoot(ri.Path)
	if err != nil {
		return nil, err
	}
	// The folder the root holds is the one that was checked (not something
	// swapped in between the look and the open).
	f, err := r.Open(".")
	if err == nil {
		id, err = openID(f)
		f.Close()
	}
	if err != nil || id != ri.ID {
		r.Close()
		return nil, fmt.Errorf("%s %w", ri.Path, ErrRootMoved)
	}
	return r, nil
}

// ErrChanged: the file changed again after the plan was made.
var ErrChanged = errors.New("it changed again since the preview: left as it is (make a new preview)")

func restoreOne(r, src *os.Root, rel string, it Item, keptAs, person string, d *Done) (int64, error) {
	in, err := src.OpenFile(rel, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		return 0, fmt.Errorf("reading the copy: %w", err)
	}
	defer in.Close()
	sfi, err := in.Stat()
	if err != nil {
		return 0, fmt.Errorf("reading the copy: %w", err)
	}
	sm := metaOf(sfi)
	if !sfi.Mode().IsRegular() || sm.Skip != "" {
		return 0, errors.New("in the copy, it isn't a plain file")
	}
	// What's there now must be what the plan saw.
	replace := false
	fi, err := r.Lstat(rel)
	switch {
	case err == nil && (it.Kind == KindMissing || it.Kind == KindDiffers && it.NowSize == 0 && it.Now.IsZero()):
		// Something new is in its place: it stays, and the restored one
		// comes back next to it.
	case err == nil:
		m := metaOf(fi)
		if !m.Regular || m.Skip != "" || m.Size != it.NowSize || m.changed().After(it.Now.Add(time.Second)) {
			return 0, ErrChanged
		}
		replace = true
	case errors.Is(err, fs.ErrNotExist):
		if it.Kind == KindDamaged || it.Kind == KindUnsure || it.Kind == KindDiffers && !it.Now.IsZero() {
			return 0, ErrChanged
		}
	default:
		return 0, err
	}
	dir, name := filepath.Split(rel)
	dir = filepath.Clean(dir)
	if err := makeDirs(r, src, dir, person); err != nil {
		return 0, fmt.Errorf("making its folder again: %w", err)
	}
	dh, err := openDirIn(r, dir)
	if err != nil {
		return 0, err
	}
	defer dh.Close()
	// Into a temporary file next to it first.
	tmp := ""
	for i := 1; i < 1000 && tmp == ""; i++ {
		t := filepath.Join(dir, fmt.Sprintf(".%s.aba-restore-%d", name, i))
		if _, err := r.Lstat(t); errors.Is(err, fs.ErrNotExist) {
			tmp = t
		}
	}
	if tmp == "" {
		return 0, errors.New("no free name for a temporary file next to it")
	}
	out, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, in)
	if err == nil && n != sm.Size {
		err = fmt.Errorf("the copy gave %d bytes, not %d", n, sm.Size)
	}
	if err == nil {
		err = out.Sync()
	}
	if err == nil {
		err = sameAs(out, in, person)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Chtimes(tmp, time.Now(), sm.Mod)
	}
	if err != nil {
		r.Remove(tmp)
		return 0, err
	}
	// The damaged one out of the way, kept: a rename that never replaces.
	if replace {
		f, err := r.OpenFile(rel, os.O_RDONLY|oNoFollow, 0)
		if err != nil {
			r.Remove(tmp)
			return 0, err
		}
		kept, err := keepAside(r, dh, f, dir, name, keptAs)
		f.Close()
		if err != nil {
			r.Remove(tmp)
			if inUse(err) {
				return 0, errors.New("a program still has it open (the frozen one? End it with Kill it, then restore again)")
			}
			return 0, err
		}
		d.Kept = filepath.Join(filepath.Dir(d.Path), filepath.Base(kept))
	}
	// Then into place, never over anything: a hard link (or, on a disk
	// without them, a rename that doesn't replace) fails if the name is
	// taken, and the restored one comes back next to it instead.
	final := rel
	if err := place(r, dh, tmp, final); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			r.Remove(tmp)
			return 0, err
		}
		for i := 1; ; i++ {
			nf, ferr := freeName(r, dir, name, "restored", i)
			if ferr != nil {
				r.Remove(tmp)
				return 0, ferr
			}
			err = place(r, dh, tmp, nf)
			if err == nil {
				final = nf
				d.As = filepath.Join(filepath.Dir(d.Path), filepath.Base(nf))
				break
			}
			if !errors.Is(err, fs.ErrExist) {
				r.Remove(tmp)
				return 0, err
			}
			i = max(i, nfIndex(nf))
		}
	}
	r.Remove(tmp)
	if sm.Attrs != 0 {
		if f, err := r.OpenFile(final, os.O_RDONLY|oNoFollow, 0); err == nil {
			setAttrs(f, sm.Attrs)
			f.Close()
		}
	}
	return n, nil
}

// place puts tmp at final in the same folder, never over anything: a hard
// link, or where the disk has none, a rename that doesn't replace.
func place(r *os.Root, dh *os.File, tmp, final string) error {
	err := r.Link(tmp, final)
	if err == nil || errors.Is(err, fs.ErrExist) {
		if err == nil {
			return nil
		}
		return fs.ErrExist
	}
	f, ferr := r.OpenFile(tmp, os.O_RDONLY|oNoFollow, 0)
	if ferr != nil {
		return ferr
	}
	defer f.Close()
	return renameExcl(dh, f, filepath.Base(final))
}

// keepAside renames f (rel in dir) to the first free "name (what).ext".
func keepAside(r *os.Root, dh, f *os.File, dir, name, what string) (string, error) {
	for i := 1; ; i++ {
		k, err := freeName(r, dir, name, what, i)
		if err != nil {
			return "", err
		}
		err = renameExcl(dh, f, filepath.Base(k))
		if err == nil {
			return k, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		i = max(i, nfIndex(k))
	}
}

// nfIndex is the number freeName put in p (1 for none).
func nfIndex(p string) int {
	b := filepath.Base(p)
	j := strings.LastIndex(b, ")")
	k := strings.LastIndex(b[:max(j, 0)], " ")
	if j < 0 || k < 0 {
		return 1
	}
	n := 0
	for _, c := range b[k+1 : j] {
		if c < '0' || c > '9' {
			return 1
		}
		n = n*10 + int(c-'0')
	}
	return max(n, 1)
}

// ErrNoName: every "(what 2)" up to 999 is taken.
var ErrNoName = errors.New("no free name next to it (999 are taken)")

// freeName is "name (what).ext" in dir, or "name (what 2).ext" and so on:
// the first from the from-th on that isn't taken.
func freeName(r *os.Root, dir, name, what string, from int) (string, error) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" { // ".profile"
		stem, ext = name, ""
	}
	for i := from; i <= 999; i++ {
		tag := what
		if i > 1 {
			tag = fmt.Sprintf("%s %d", what, i)
		}
		p := filepath.Join(dir, fmt.Sprintf("%s (%s)%s", stem, tag, ext))
		if _, err := r.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			return p, nil
		}
	}
	return "", ErrNoName
}

// makeDirs makes the folders of dir that are gone, each the person's, with
// its copy's permissions (src is the copy's root).
func makeDirs(r, src *os.Root, dir, person string) error {
	if dir == "." || dir == "" {
		return nil
	}
	fi, err := r.Lstat(dir)
	if err == nil {
		if !fi.IsDir() {
			return errors.New("something else is where the folder was")
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := makeDirs(r, src, filepath.Dir(dir), person); err != nil {
		return err
	}
	if err := r.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	d, err := openDirIn(r, dir)
	if err != nil {
		return err
	}
	defer d.Close()
	s, err := openDirIn(src, dir)
	if err != nil {
		return nil // made; its details stay the defaults
	}
	defer s.Close()
	return sameAs(d, s, person)
}
