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
	Roots []string
	// Readers: each copy the plan uses, opened (by copy ID).
	Readers map[string]Reader
	Bait    func(path string) bool
	BaitIDs map[string]bool
	// Unsure: also restore the files that changed while it ran without
	// looking encrypted.
	Unsure bool
	// Progress, if set, hears about each file.
	Progress func(done, total int)
}

// Restore puts back what the plan says, never over anything it didn't
// expect to find (see docs/ransomware-undo.md, "Conflicts").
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
	roots := map[string]*os.Root{}
	defer func() {
		for _, r := range roots {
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
			base := rootOf(env.Roots, it.Path)
			if base == "" {
				return errors.New("it's outside the folders ABA restores")
			}
			r := roots[base]
			if r == nil {
				var err error
				if r, err = os.OpenRoot(base); err != nil {
					return err
				}
				roots[base] = r
			}
			rd := env.Readers[it.Copy]
			if rd == nil {
				return errors.New("its copy isn't open")
			}
			rel, err := filepath.Rel(base, it.Path)
			if err != nil {
				return err
			}
			n, err := restoreOne(r, rel, rd.Path(it.Path), it, keptAs, &d)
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

// rootOf is the longest root path is in.
func rootOf(roots []string, path string) string {
	best := ""
	for _, r := range roots {
		if within(path, r) && len(r) > len(best) {
			best = r
		}
	}
	return best
}

// ErrChanged: the file changed again after the plan was made.
var ErrChanged = errors.New("it changed again since the preview: left as it is (make a new preview)")

func restoreOne(r *os.Root, rel, src string, it Item, keptAs string, d *Done) (int64, error) {
	if src == "" {
		return 0, errors.New("it isn't in the copy")
	}
	sm, err := statMeta(src)
	if err != nil {
		return 0, fmt.Errorf("reading the copy: %w", err)
	}
	if !sm.Regular || sm.Skip != "" {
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
	if err := makeDirs(r, dir, filepath.Dir(src)); err != nil {
		return 0, fmt.Errorf("making its folder again: %w", err)
	}
	// Into a temporary file next to it first.
	in, err := openRead(src)
	if err != nil {
		return 0, fmt.Errorf("reading the copy: %w", err)
	}
	defer in.Close()
	tmp := filepath.Join(dir, "."+name+".aba-restore")
	for i := 2; ; i++ {
		if _, err := r.Lstat(tmp); errors.Is(err, fs.ErrNotExist) {
			break
		}
		tmp = filepath.Join(dir, fmt.Sprintf(".%s.aba-restore-%d", name, i))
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
		err = sameAs(out, in, sm)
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
	// The damaged one out of the way, kept.
	if replace {
		kept := freeName(r, dir, name, keptAs)
		if err := r.Rename(rel, kept); err != nil {
			r.Remove(tmp)
			if inUse(err) {
				return 0, errors.New("a program still has it open (the frozen one? End it with Kill it, then restore again)")
			}
			return 0, err
		}
		d.Kept = filepath.Join(filepath.Dir(d.Path), filepath.Base(kept))
	}
	// Then into place, never over anything: a hard link fails if the name
	// is taken (a rename would replace it).
	final := rel
	if err := r.Link(tmp, final); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			// A disk without hard links (FAT): rename, after a last look.
			if _, lerr := r.Lstat(final); errors.Is(lerr, fs.ErrNotExist) {
				if rerr := r.Rename(tmp, final); rerr == nil {
					return n, nil
				}
			}
		}
		final = freeName(r, dir, name, "restored")
		if err := r.Link(tmp, final); err != nil {
			if rerr := r.Rename(tmp, final); rerr != nil {
				r.Remove(tmp)
				return 0, rerr
			}
			d.As = filepath.Join(filepath.Dir(d.Path), filepath.Base(final))
			return n, nil
		}
		d.As = filepath.Join(filepath.Dir(d.Path), filepath.Base(final))
	}
	r.Remove(tmp)
	return n, nil
}

// freeName is "name (what).ext" in dir, or "name (what 2).ext" and so on:
// the first that isn't taken.
func freeName(r *os.Root, dir, name, what string) string {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" { // ".profile"
		stem, ext = name, ""
	}
	for i := 1; ; i++ {
		tag := what
		if i > 1 {
			tag = fmt.Sprintf("%s %d", what, i)
		}
		p := filepath.Join(dir, fmt.Sprintf("%s (%s)%s", stem, tag, ext))
		if _, err := r.Lstat(p); errors.Is(err, fs.ErrNotExist) || i > 999 {
			return p
		}
	}
}

// makeDirs makes the folders of dir that are gone, each as its copy was
// (owner, permissions): src is the copy's version of dir.
func makeDirs(r *os.Root, dir, src string) error {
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
	if err := makeDirs(r, filepath.Dir(dir), filepath.Dir(src)); err != nil {
		return err
	}
	if err := r.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	d, err := r.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	s, err := openDir(src)
	if err != nil {
		return nil // made; its details stay the defaults
	}
	defer s.Close()
	sm, _ := statMeta(src)
	return sameAs(d, s, sm)
}
