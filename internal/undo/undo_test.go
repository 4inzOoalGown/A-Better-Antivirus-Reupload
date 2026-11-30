package undo

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// t0 is ahead of the clock: files a test writes get their change time now,
// before t0, so the times a test sets are the ones that count.
func init() { freeSpace = func(string) (int64, int64, error) { return 900 << 30, 1000 << 30, nil } }

var t0 = time.Now().Add(2 * time.Hour).Truncate(time.Second)

func cp(id string, at time.Time) config.UndoCopy {
	return config.UndoCopy{ID: id, Volume: "C", Created: at}
}

func TestDue(t *testing.T) {
	p := PolicyOf(config.Undo{On: true})
	if p.Every != 4*time.Hour || p.CapPercent != 3 {
		t.Fatalf("defaults: %+v", p)
	}
	if !Due(p, nil, "C", t0) {
		t.Error("no copy yet: due")
	}
	own := []config.UndoCopy{cp("a", t0.Add(-3*time.Hour))}
	if Due(p, own, "C", t0) {
		t.Error("3 h old: not due")
	}
	if !Due(p, own, "D", t0) {
		t.Error("another disk has none: due")
	}
	if !Due(p, []config.UndoCopy{cp("a", t0.Add(-4*time.Hour))}, "C", t0) {
		t.Error("4 h old: due")
	}
	if !Due(p, []config.UndoCopy{cp("a", t0.Add(48*time.Hour))}, "C", t0) {
		t.Error("from the future (clock put back): due")
	}
	if got := PolicyOf(config.Undo{EveryHours: 3, KeepDays: 9, CapPercent: 50}); got.Every != 4*time.Hour || got.CapPercent != 3 {
		t.Errorf("unknown choices fall back to the defaults: %+v", got)
	}
}

func TestRoom(t *testing.T) {
	p := PolicyOf(config.Undo{On: true})
	if why := Room(p, Space{Total: 1000, Free: 99}); !strings.Contains(why, "free") {
		t.Errorf("under the floor: %q", why)
	}
	if why := Room(p, Space{Total: 1000, Free: 500, Known: true, Used: 30}); !strings.Contains(why, "limit") {
		t.Errorf("at the cap: %q", why)
	}
	if why := Room(p, Space{Total: 1000, Free: 500, Known: true, Used: 20}); why != "" {
		t.Errorf("room: %q", why)
	}
}

func TestPrune(t *testing.T) {
	p := PolicyOf(config.Undo{On: true}) // keep 3 days (1 on a Mac)
	keep := p.Keep
	own := []config.UndoCopy{
		cp("old", t0.Add(-keep-time.Hour)),
		cp("held", t0.Add(-keep-2*time.Hour)),
		cp("new", t0.Add(-time.Hour)),
		{ID: "other-disk", Volume: "D", Created: t0.Add(-keep - time.Hour)},
	}
	own[1].Held = t0.Add(time.Hour)
	drops := Prune(p, own, "C", Space{Total: 1000, Free: 900}, t0)
	if len(drops) != 1 || drops[0].Copy.ID != "old" {
		t.Fatalf("drops %+v, want only old", drops)
	}
	// Over the cap: the oldest that isn't held, never the newest.
	drops = Prune(p, own[1:3], "C", Space{Total: 1000, Free: 900, Known: true, Used: 200}, t0)
	if len(drops) != 0 {
		t.Fatalf("held and newest stay: %+v", drops)
	}
	own2 := []config.UndoCopy{cp("a", t0.Add(-3*time.Hour)), cp("b", t0.Add(-2*time.Hour)), cp("c", t0.Add(-time.Hour))}
	drops = Prune(p, own2, "C", Space{Total: 1000, Free: 50}, t0)
	if len(drops) != 1 || drops[0].Copy.ID != "a" || !strings.Contains(drops[0].Why, "free") {
		t.Fatalf("under the floor: %+v", drops)
	}
	// More than MaxCopies.
	var many []config.UndoCopy
	for i := 0; i < MaxCopies+3; i++ {
		many = append(many, cp(string(rune('A'+i)), t0.Add(-time.Duration(MaxCopies+3-i)*time.Minute)))
	}
	drops = Prune(p, many, "C", Space{}, t0)
	if len(drops) != 3 || drops[0].Copy.ID != "A" {
		t.Fatalf("over the count: %+v", drops)
	}
	// Made while the clock was days ahead: let go.
	drops = Prune(p, []config.UndoCopy{cp("future", t0.Add(30*time.Hour)), cp("now", t0)}, "C", Space{}, t0)
	if len(drops) != 1 || drops[0].Copy.ID != "future" {
		t.Fatalf("future: %+v", drops)
	}
}

func TestHold(t *testing.T) {
	own := []config.UndoCopy{cp("a", t0.Add(-5*time.Hour)), cp("b", t0.Add(-time.Hour)), cp("c", t0.Add(time.Hour)),
		{ID: "d", Volume: "D", Created: t0.Add(-2 * time.Hour)}}
	// Only the copy a restore would use, per disk: the newest from before.
	held := Hold(own, t0, "x", t0.Add(HoldFor))
	if !held[0].Held.IsZero() || !held[1].Held.Equal(t0.Add(HoldFor)) || !held[2].Held.IsZero() || !held[3].Held.Equal(t0.Add(HoldFor)) {
		t.Fatalf("held %+v", held)
	}
	held = Hold(held, t0, "y", t0.Add(time.Hour))
	if len(held[1].HeldFor) != 2 || !held[1].Held.Equal(t0.Add(HoldFor)) {
		t.Fatalf("second catch: %+v", held[1])
	}
	held = Release(held, "x")
	if held[1].Held.IsZero() {
		t.Fatal("still held for y")
	}
	held = Release(held, "y")
	if !held[1].Held.IsZero() || len(held[1].HeldFor) != 0 {
		t.Fatalf("released: %+v", held[1])
	}
}

// ABA's cap counts only ABA's share: System Restore's copies (the baseline
// before ABA had any) don't starve it.
func TestRoomCountsOnlyABA(t *testing.T) {
	p := PolicyOf(config.Undo{On: true}) // 3%
	sp := Space{Total: 1000, Free: 500, Known: true, Used: 145, Others: 120}
	if why := Room(p, sp); why != "" {
		t.Errorf("ABA uses 25 of 1000: %q", why)
	}
	sp.Used = 150
	if why := Room(p, sp); why == "" {
		t.Error("ABA uses 30 of 1000: at its 3%")
	}
	own := []config.UndoCopy{cp("a", t0.Add(-3*time.Hour)), cp("b", t0.Add(-time.Hour))}
	if d := Prune(p, own, "C", Space{Total: 1000, Free: 500, Known: true, Used: 150, Others: 120}, t0); len(d) != 0 {
		t.Errorf("not over: %+v", d)
	}
}

// ---- plan and restore, on two real folders: the copy and now ----

type dirReader struct{ live, copy string }

func (r dirReader) Path(live string) string {
	rel, err := filepath.Rel(r.live, live)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}
	return filepath.Join(r.copy, rel)
}
func (dirReader) Close() error { return nil }

type lab struct {
	t          *testing.T
	live, copy string
	from, to   time.Time
}

func newLab(t *testing.T) *lab {
	d := t.TempDir()
	l := &lab{t: t, live: filepath.Join(d, "home"), copy: filepath.Join(d, "copy"), from: t0, to: t0.Add(time.Minute)}
	os.MkdirAll(l.live, 0o755)
	os.MkdirAll(l.copy, 0o755)
	return l
}

func (l *lab) put(root, rel string, data []byte, at time.Time) {
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		l.t.Fatal(err)
	}
	os.Chtimes(p, at, at)
}

func (l *lab) both(rel string, data []byte, at time.Time) {
	l.put(l.copy, rel, data, at)
	l.put(l.live, rel, data, at)
}

func (l *lab) dirTime(root, rel string, at time.Time) { os.Chtimes(filepath.Join(root, rel), at, at) }

// list is listDir with the change and birth times made the modified time
// (a test can't set a file's ctime).
func list(dir string) ([]Meta, error) {
	ms, err := listDir(dir)
	for i := range ms {
		ms[i].Change, ms[i].Birth = ms[i].Mod, ms[i].Mod
	}
	return ms, err
}

func (l *lab) input(bait func(string) bool) Input {
	return Input{
		Roots: []string{l.live}, From: l.from, To: l.to, Bait: bait, List: list,
		Open: func(string) (Copy, Reader) {
			return Copy{ID: "copy1", Created: l.from.Add(-time.Hour)}, dirReader{l.live, l.copy}
		},
	}
}

func noise(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func kinds(items []Item) map[string]string {
	m := map[string]string{}
	for _, it := range items {
		m[filepath.Base(it.Path)] = it.Kind
	}
	return m
}

func TestPlanAndRestore(t *testing.T) {
	l := newLab(t)
	before := l.from.Add(-2 * time.Hour)
	during := l.from.Add(20 * time.Second)
	after := l.to.Add(time.Hour)
	doc := append([]byte("PK\x03\x04"), bytes.Repeat([]byte("word "), 300)...)

	l.both("Desktop/a.txt", []byte("hello, this is a letter\n"), before)
	l.put(l.live, "Desktop/a.txt", noise(400), during) // encrypted in place
	l.both("Desktop/b.docx", doc, before)
	os.Remove(filepath.Join(l.live, "Desktop/b.docx")) // encrypted to a new name
	l.put(l.live, "Desktop/b.docx.locked", noise(1300), during)
	l.put(l.live, "Desktop/HOW_TO_DECRYPT.txt", []byte("pay"), during)
	l.both("Desktop/bait.txt", []byte("passwords"), before)
	l.put(l.live, "Desktop/bait.txt", noise(64), during) // ABA's bait: never touched
	l.both("Documents/same.jpg", append([]byte{0xff, 0xd8, 0xff}, noise(500)...), before)
	l.both("Documents/mine.txt", []byte("v1"), before.Add(-time.Hour))
	l.put(l.live, "Documents/mine.txt", []byte("v2, my edit"), before) // my own edit, before it
	l.both("Documents/later.txt", []byte("v1"), before)
	l.put(l.live, "Documents/later.txt", []byte("v2 after"), after) // my work since
	l.both("Documents/notes.txt", []byte("shopping list: eggs"), before)
	l.put(l.live, "Documents/notes.txt", []byte("shopping list: eggs, milk"), during) // changed, not scrambled
	l.both("Documents/sub/deep.txt", []byte("deep file"), before)
	os.RemoveAll(filepath.Join(l.live, "Documents/sub")) // a folder it deleted
	l.both("Pictures/old.png", []byte("\x89PNG old"), before)
	os.Remove(filepath.Join(l.live, "Pictures/old.png")) // deleted before (its folder didn't change while it ran)
	l.dirTime(l.live, "Pictures", before)
	l.dirTime(l.live, "Desktop", during)
	l.dirTime(l.live, "Documents", during)

	bait := filepath.Join(l.live, "Desktop/bait.txt")
	isBait := func(p string) bool { return p == bait }
	var p Plan
	MakePlan(l.input(isBait), &p)

	if got := kinds(p.Restore); len(got) != 3 || got["a.txt"] != KindDamaged || got["b.docx"] != KindMissing || got["deep.txt"] != KindMissing {
		t.Fatalf("restore %v", got)
	}
	if got := kinds(p.Unsure); len(got) != 1 || got["notes.txt"] != KindUnsure {
		t.Errorf("unsure %v", got)
	}
	if got := kinds(p.Kept); got["mine.txt"] != KindBefore || got["later.txt"] != KindAfter || got["old.png"] != KindGone || len(got) != 3 {
		t.Errorf("kept %v", got)
	}
	if got := kinds(p.New); len(got) != 2 || got["b.docx.locked"] != KindNew || got["HOW_TO_DECRYPT.txt"] != KindNew {
		t.Errorf("new %v", got)
	}
	for _, it := range append(append(p.Restore, p.Kept...), p.New...) {
		if it.Path == bait {
			t.Fatal("a bait is in the plan")
		}
	}

	out := Restore(&p, Env{Readers: map[string]Reader{"copy1": dirReader{l.live, l.copy}}, Bait: isBait})
	if len(out.Failed) != 0 || len(out.Restored) != 3 {
		t.Fatalf("outcome %+v", out)
	}
	for _, rel := range []string{"Desktop/a.txt", "Desktop/b.docx", "Documents/sub/deep.txt"} {
		got, err := os.ReadFile(filepath.Join(l.live, rel))
		want, _ := os.ReadFile(filepath.Join(l.copy, rel))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s not restored exactly: %v", rel, err)
		}
		fi, _ := os.Stat(filepath.Join(l.live, rel))
		ci, _ := os.Stat(filepath.Join(l.copy, rel))
		if !fi.ModTime().Equal(ci.ModTime()) {
			t.Errorf("%s modified time %v, want the copy's %v", rel, fi.ModTime(), ci.ModTime())
		}
	}
	if b, err := os.ReadFile(filepath.Join(l.live, "Desktop/a (damaged copy).txt")); err != nil || len(b) != 400 {
		t.Errorf("the damaged one isn't kept: %v", err)
	}
	for rel, want := range map[string]string{"Documents/mine.txt": "v2, my edit", "Documents/later.txt": "v2 after", "Documents/notes.txt": "shopping list: eggs, milk"} {
		if b, _ := os.ReadFile(filepath.Join(l.live, rel)); string(b) != want {
			t.Errorf("%s was touched: %q", rel, b)
		}
	}
	if b, _ := os.ReadFile(bait); len(b) != 64 {
		t.Error("the bait was touched")
	}
	if _, err := os.Stat(filepath.Join(l.live, "Desktop/b.docx.locked")); err != nil {
		t.Error("new files are left where they are")
	}
	ents, _ := os.ReadDir(filepath.Join(l.live, "Desktop"))
	for _, e := range ents {
		if strings.Contains(e.Name(), "aba-restore") {
			t.Errorf("temporary file left: %s", e.Name())
		}
	}

	// Again: nothing left to do but the unsure one, which --unsure takes.
	var p2 Plan
	MakePlan(l.input(isBait), &p2)
	if len(p2.Restore) != 0 {
		t.Errorf("second plan restores %v", kinds(p2.Restore))
	}
	out = Restore(&p2, Env{Readers: map[string]Reader{"copy1": dirReader{l.live, l.copy}}, Unsure: true})
	if len(out.Restored) != 1 {
		t.Fatalf("unsure restore %+v", out)
	}
	if b, _ := os.ReadFile(filepath.Join(l.live, "Documents/notes.txt")); string(b) != "shopping list: eggs" {
		t.Errorf("notes.txt %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(l.live, "Documents/notes (damaged copy).txt")); string(b) != "shopping list: eggs, milk" {
		t.Errorf("notes kept %q", b)
	}
}

func TestRestoreNeverOverwrites(t *testing.T) {
	l := newLab(t)
	before, during := l.from.Add(-time.Hour), l.from.Add(5*time.Second)
	l.both("Docs/x.txt", []byte("original"), before)
	l.both("Docs/y.txt", []byte("original y"), before)
	l.put(l.live, "Docs/y.txt", noise(100), during)
	os.Remove(filepath.Join(l.live, "Docs/x.txt"))
	l.dirTime(l.live, "Docs", during)
	var p Plan
	MakePlan(l.input(nil), &p)
	if len(p.Restore) != 2 {
		t.Fatalf("plan %v", kinds(p.Restore))
	}
	// Meanwhile: you saved a new x.txt, and y.txt changed again.
	l.put(l.live, "Docs/x.txt", []byte("brand new"), time.Now())
	l.put(l.live, "Docs/y.txt", []byte("changed again"), time.Now())
	out := Restore(&p, Env{Readers: map[string]Reader{"copy1": dirReader{l.live, l.copy}}})
	if b, _ := os.ReadFile(filepath.Join(l.live, "Docs/x.txt")); string(b) != "brand new" {
		t.Errorf("x.txt overwritten: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(l.live, "Docs/x (restored).txt")); string(b) != "original" {
		t.Errorf("x restored next to it: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(l.live, "Docs/y.txt")); string(b) != "changed again" {
		t.Errorf("y.txt overwritten: %q", b)
	}
	if len(out.Failed) != 1 || !strings.Contains(out.Failed[0].Err, "changed again") {
		t.Errorf("failed %+v", out.Failed)
	}
}

func TestRestoreStaysInside(t *testing.T) {
	l := newLab(t)
	outside := filepath.Join(filepath.Dir(l.live), "outside")
	os.MkdirAll(outside, 0o755)
	before, during := l.from.Add(-time.Hour), l.from.Add(5*time.Second)
	l.both("Docs/x.txt", []byte("original"), before)
	os.Remove(filepath.Join(l.live, "Docs/x.txt"))
	l.dirTime(l.live, "Docs", during)
	var p Plan
	MakePlan(l.input(nil), &p)
	if len(p.Restore) != 1 {
		t.Fatalf("plan %v", kinds(p.Restore))
	}
	// Then the folder becomes a link to somewhere else.
	os.RemoveAll(filepath.Join(l.live, "Docs"))
	if err := os.Symlink(outside, filepath.Join(l.live, "Docs")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	Restore(&p, Env{Readers: map[string]Reader{"copy1": dirReader{l.live, l.copy}}})
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Fatalf("wrote outside the user folder: %v", ents)
	}
}

func TestManualPlan(t *testing.T) {
	l := newLab(t)
	l.both("Docs/a.txt", []byte("one"), t0.Add(-2*time.Hour))
	l.put(l.live, "Docs/a.txt", []byte("two!"), t0.Add(time.Hour))
	l.both("Docs/b.txt", []byte("b"), t0.Add(-2*time.Hour))
	in := l.input(nil)
	in.Manual = true
	var p Plan
	p.Manual = true
	MakePlan(in, &p)
	if got := kinds(p.Restore); len(got) != 1 || got["a.txt"] != KindDiffers {
		t.Fatalf("manual %v", got)
	}
	out := Restore(&p, Env{Readers: map[string]Reader{"copy1": dirReader{l.live, l.copy}}})
	if len(out.Restored) != 1 || !strings.HasSuffix(out.Restored[0].Kept, "a (before undo).txt") {
		t.Fatalf("manual restore %+v", out)
	}
}

func TestScope(t *testing.T) {
	u := config.UserInfo{Profile: filepath.FromSlash("/home/me"), Desktop: filepath.FromSlash("/home/me/Desktop"), Documents: filepath.FromSlash("/data/Docs")}
	roots, skip := Scope(u)
	if len(roots) != 2 {
		t.Fatalf("roots %v", roots)
	}
	for p, want := range map[string]bool{
		"/home/me/.cache/x":        true,
		"/home/me/Desktop/a.txt":   false,
		"/home/me/Desktop/.hidden": false,
		"/data/Docs/x":             false,
		"/home/me/" + skipTopOr():  skipTopOr() != "x",
	} {
		if got := skip(filepath.FromSlash(p)); got != want {
			t.Errorf("skip(%s) = %v", p, got)
		}
	}
}

func skipTopOr() string {
	if len(skipTop) > 0 {
		return skipTop[0] + "/x"
	}
	return "x"
}

func TestNames(t *testing.T) {
	d := t.TempDir()
	r, _ := os.OpenRoot(d)
	defer r.Close()
	name := func(n, what string) string { s, _ := freeName(r, ".", n, what, 1); return s }
	if got := name("report.docx", "damaged copy"); got != "report (damaged copy).docx" {
		t.Error(got)
	}
	os.WriteFile(filepath.Join(d, "report (damaged copy).docx"), nil, 0o644)
	if got := name("report.docx", "damaged copy"); got != "report (damaged copy 2).docx" {
		t.Error(got)
	}
	if got := name(".profile", "restored"); got != ".profile (restored)" {
		t.Error(got)
	}
	// Past 999 taken: an error, never a name that's taken.
	os.WriteFile(filepath.Join(d, "x (k).txt"), nil, 0o644)
	for i := 2; i <= 999; i++ {
		os.WriteFile(filepath.Join(d, "x (k "+strconv.Itoa(i)+").txt"), nil, 0o644)
	}
	if got, err := freeName(r, ".", "x.txt", "k", 1); err != ErrNoName {
		t.Errorf("999 taken: %q %v", got, err)
	}
	if nfIndex("a (restored 12).txt") != 12 || nfIndex("a (restored).txt") != 1 {
		t.Error("nfIndex")
	}
}

// renameExcl never replaces: the name taken is an error.
func TestRenameExcl(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "a"), []byte("a"), 0o644)
	os.WriteFile(filepath.Join(d, "b"), []byte("b"), 0o644)
	r, _ := os.OpenRoot(d)
	defer r.Close()
	dh, _ := openDirIn(r, ".")
	defer dh.Close()
	f, _ := r.Open("a")
	if err := renameExcl(dh, f, "b"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("over b: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(d, "b")); string(b) != "b" {
		t.Fatal("b was replaced")
	}
	if err := renameExcl(dh, f, "c"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if b, _ := os.ReadFile(filepath.Join(d, "c")); string(b) != "a" {
		t.Fatal("not renamed")
	}
}

func TestEntropy(t *testing.T) {
	if e := entropy(noise(4096)); e < 7.9 {
		t.Errorf("noise %.2f", e)
	}
	if e := entropy(bytes.Repeat([]byte("hello world "), 300)); e > 4 {
		t.Errorf("text %.2f", e)
	}
}

// A bait the attack renamed after the copy is still the bait: never read
// (it would trip ABA) or restored, under its new name either.
func TestRenamedBaitIsLeftAlone(t *testing.T) {
	l := newLab(t)
	before, during := l.from.Add(-time.Hour), l.from.Add(5*time.Second)
	l.both("Desktop/passwords.txt", []byte("bait"), before)
	l.both("Desktop/a.txt", []byte("mine"), before)
	// the copy is a hard link of the same file here, as a shadow copy keeps
	// a file's identity
	os.Remove(filepath.Join(l.copy, "Desktop/passwords.txt"))
	if err := os.Link(filepath.Join(l.live, "Desktop/passwords.txt"), filepath.Join(l.copy, "Desktop/passwords.txt")); err != nil {
		t.Skip("no hard links here:", err)
	}
	os.Rename(filepath.Join(l.live, "Desktop/passwords.txt"), filepath.Join(l.live, "Desktop/aaa.locked"))
	l.put(l.live, "Desktop/a.txt", noise(64), during)
	l.dirTime(l.live, "Desktop", during)
	bait := filepath.Join(l.live, "Desktop/passwords.txt")
	in := l.input(func(p string) bool { return p == bait })
	in.BaitPaths = []string{bait}
	peeked := map[string]bool{}
	in.Peek = func(p string) ([]byte, error) {
		peeked[filepath.Base(p)] = true
		b, err := os.ReadFile(p)
		return b[:min(len(b), PeekSize)], err
	}
	var p Plan
	MakePlan(in, &p)
	if peeked["aaa.locked"] || peeked["passwords.txt"] {
		t.Fatalf("read a bait: %v", peeked)
	}
	for _, l := range [][]Item{p.Restore, p.Unsure, p.New, p.Kept, p.Skipped} {
		for _, it := range l {
			if strings.Contains(it.Path, "aaa.locked") || strings.Contains(it.Path, "passwords") {
				t.Fatalf("the bait is in the plan: %+v", it)
			}
		}
	}
	if got := kinds(p.Restore); got["a.txt"] != KindDamaged {
		t.Fatalf("restore %v", got)
	}
}

// No room for what comes back plus the floor: nothing is restored.
func TestRestoreNeedsRoom(t *testing.T) {
	l := newLab(t)
	l.both("Docs/x.txt", []byte("original"), l.from.Add(-time.Hour))
	os.Remove(filepath.Join(l.live, "Docs/x.txt"))
	l.dirTime(l.live, "Docs", l.from.Add(5*time.Second))
	var p Plan
	MakePlan(l.input(nil), &p)
	old := freeSpace
	defer func() { freeSpace = old }()
	freeSpace = func(string) (int64, int64, error) { return 99 << 30, 1000 << 30, nil } // 9.9 % free
	out := Restore(&p, Env{Readers: map[string]Reader{"copy1": dirReader{l.live, l.copy}}})
	if len(out.Restored) != 0 || len(out.Failed) != 1 || out.Failed[0].Err != ErrNoRoom.Error() {
		t.Fatalf("%+v", out)
	}
}

// A root swapped for a link (or another folder) after the preview: nothing
// is written there.
func TestRestoreRootSwapped(t *testing.T) {
	l := newLab(t)
	l.both("Docs/x.txt", []byte("original"), l.from.Add(-time.Hour))
	os.Remove(filepath.Join(l.live, "Docs/x.txt"))
	l.dirTime(l.live, "Docs", l.from.Add(5*time.Second))
	var p Plan
	MakePlan(l.input(nil), &p)
	if len(p.Restore) != 1 || len(p.Roots) != 1 || p.Roots[0].ID == "" || p.Digest == "" {
		t.Fatalf("plan %+v", p)
	}
	elsewhere := filepath.Join(filepath.Dir(l.live), "elsewhere")
	os.MkdirAll(filepath.Join(elsewhere, "Docs"), 0o755)
	os.Rename(l.live, l.live+".old")
	if err := os.Symlink(elsewhere, l.live); err != nil {
		t.Skip(err)
	}
	out := Restore(&p, Env{Readers: map[string]Reader{"copy1": dirReader{l.live + ".old", l.copy}}})
	if len(out.Restored) != 0 || len(out.Failed) != 1 || !strings.Contains(out.Failed[0].Err, "link") {
		t.Fatalf("%+v", out)
	}
	if ents, _ := os.ReadDir(filepath.Join(elsewhere, "Docs")); len(ents) != 0 {
		t.Fatal("wrote through the link")
	}
	// Another real folder in its place: not the one the preview looked at.
	os.Remove(l.live)
	os.MkdirAll(filepath.Join(l.live, "Docs"), 0o755)
	out = Restore(&p, Env{Readers: map[string]Reader{"copy1": dirReader{l.live + ".old", l.copy}}})
	if len(out.Failed) != 1 || !strings.Contains(out.Failed[0].Err, "isn't the folder the preview looked at") {
		t.Fatalf("%+v", out)
	}
}

func TestFitLimit(t *testing.T) {
	const G = int64(1) << 30
	const total = 100 * G
	want := 3 * G // the default, 3% of 100 GB
	sp := func(used, max int64) Space { return Space{Known: true, Total: total, Used: used, Max: max} }
	// First look, a maximum there already (System Restore's 5%): raised by
	// ABA's cap, so ABA's copies never push System Restore's points out;
	// what it was remembered.
	if tg, ch, r := FitLimit(nil, sp(2*G, 5*G), want); !ch || tg != 8*G || r.Before != 5*G || r.Set != 8*G || r.Created {
		t.Fatalf("raise: %d %v %+v", tg, ch, r)
	}
	// One bigger than the cap is raised too (never lowered): 10% -> 13%.
	if tg, ch, r := FitLimit(nil, sp(G, 10*G), want); !ch || tg != 13*G || r.Before != 10*G {
		t.Fatalf("bigger: %d %v %+v", tg, ch, r)
	}
	// Unlimited, or half the disk or more: left alone, remembered as it is.
	for _, m := range []int64{Unlimited, total / 2, total} {
		if _, ch, r := FitLimit(nil, sp(G, m), want); ch || r == nil || r.Before != m || r.Set != m {
			t.Fatalf("%d: %v %+v", m, ch, r)
		}
		if _, ch, r := FitLimit(&config.UndoStorage{Before: m, Set: m}, sp(G, m), want); ch || r.Theirs {
			t.Fatalf("%d again: changed", m)
		}
	}
	// No shadow storage before ABA's first copy (Windows made it with its
	// own default, 10% in the lab): ABA's, set to the cap right after.
	created := &config.UndoStorage{Created: true, Set: 10 * G}
	if tg, ch, r := FitLimit(created, sp(G/10, 10*G), want); !ch || tg != want || r.Set != want || !r.Created {
		t.Fatalf("created: %d %v %+v", tg, ch, r)
	}
	rec := &config.UndoStorage{Before: 5 * G, Set: 8 * G}
	// The cap lowered (5% -> 2%): Before plus the new cap, never below
	// Before, and only while the copies hold well under it.
	if tg, ch, r := FitLimit(rec, sp(4*G, 8*G), 2*G); !ch || tg != 7*G || r.Set != 7*G || r.Before != 5*G {
		t.Fatalf("lower: %d %v %+v", tg, ch, r)
	}
	if _, ch, _ := FitLimit(rec, sp(7*G, 8*G), 2*G); ch {
		t.Fatal("lowered below what the copies hold")
	}
	if _, ch, _ := FitLimit(rec, sp(7*G-total/200+1, 8*G), 2*G); ch {
		t.Fatal("lowered to within the margin of what the copies hold")
	}
	if _, ch, _ := FitLimit(rec, sp(7*G-total/200, 8*G), 2*G); !ch {
		t.Fatal("not lowered with the margin free")
	}
	// The cap raised: up at once, whatever the copies hold, Before kept.
	if tg, ch, r := FitLimit(rec, sp(8*G, 8*G), 5*G); !ch || tg != 10*G || r.Before != 5*G {
		t.Fatalf("raise again: %d %v %+v", tg, ch, r)
	}
	// As it should be: nothing to do.
	if _, ch, _ := FitLimit(rec, sp(G, 8*G), want); ch {
		t.Fatal("changed for nothing")
	}
	// An administrator lowered it since: theirs, and never raised again.
	_, ch, r := FitLimit(rec, sp(G/2, 2*G), want)
	if ch || r == nil || !r.Theirs || r.Set != 2*G {
		t.Fatalf("theirs: %v %+v", ch, r)
	}
	if _, ch, r2 := FitLimit(r, sp(G/2, 2*G), want); ch || !r2.Theirs {
		t.Fatal("raised again after an administrator's change")
	}
	if ok, why := LimitBack(*r, sp(0, 2*G)); ok || why != nil {
		t.Fatal("theirs is never put back")
	}
	// Putting it back.
	if ok, why := LimitBack(*rec, sp(4*G, 8*G)); !ok || why != nil {
		t.Fatal("back")
	}
	if ok, why := LimitBack(*rec, sp(6*G, 8*G)); ok || why != ErrStorageGrew {
		t.Fatal("grew")
	}
	if ok, _ := LimitBack(*rec, sp(G/2, 9*G)); ok {
		t.Fatal("changed since")
	}
	if ok, _ := LimitBack(config.UndoStorage{Created: true, Set: want}, sp(0, want)); ok {
		t.Fatal("none before")
	}
	if ok, _ := LimitBack(config.UndoStorage{Before: Unlimited, Set: Unlimited}, sp(0, Unlimited)); ok {
		t.Fatal("left alone: nothing to put back")
	}
}

// Someone who turned undo on when the default was 10% (zero in their
// config) gets 3% from the next check, and nothing of anyone's is deleted
// for it: the maximum ABA raised comes down only as far as Before plus 3%,
// and only once the copies hold well under that. An explicit earlier
// choice (10, 15, 20) is kept.
func TestCapLoweredFromTheOldDefault(t *testing.T) {
	const G = int64(1) << 30
	const total = 100 * G
	if got := (config.Undo{On: true}).Cap(); got != 3 {
		t.Fatalf("default cap %d%%, want 3%%", got)
	}
	for _, c := range []struct{ set, want int }{{0, 3}, {2, 2}, {3, 3}, {5, 5}, {10, 10}, {15, 15}, {20, 20}, {7, 3}, {-1, 3}} {
		if got := (config.Undo{CapPercent: c.set}).Cap(); got != c.want {
			t.Errorf("cap %d: %d, want %d", c.set, got, c.want)
		}
	}
	want := total / 100 * int64((config.Undo{}).Cap())
	sp := func(used, max int64) Space { return Space{Known: true, Total: total, Used: used, Max: max} }
	// Raised from System Restore's 5% to the old 10% cap, copies holding 9%:
	// left as it is (it would delete copies), whatever the check.
	old := &config.UndoStorage{Before: 5 * G, Set: 10 * G}
	if _, ch, _ := FitLimit(old, sp(9*G, 10*G), want); ch {
		t.Fatal("lowered below what the copies hold")
	}
	// Once ABA's own pruning got them under: down to 5% + 3%.
	if tg, ch, r := FitLimit(old, sp(5*G, 10*G), want); !ch || tg != 8*G || r.Before != 5*G {
		t.Fatalf("down: %d %v %+v", tg, ch, r)
	}
	// Created by ABA's first copy and fitted to the old 10%: down to 3% once
	// the copies hold under 2.5%.
	made := &config.UndoStorage{Created: true, Set: 10 * G}
	if _, ch, _ := FitLimit(made, sp(3*G, 10*G), want); ch {
		t.Fatal("created: lowered too soon")
	}
	if tg, ch, _ := FitLimit(made, sp(2*G, 10*G), want); !ch || tg != want {
		t.Fatalf("created: %d %v", tg, ch)
	}
	// Left alone under the old rule because it was 12% already: now raised
	// by the cap (never lowered).
	if tg, ch, _ := FitLimit(&config.UndoStorage{Before: 12 * G, Set: 12 * G}, sp(G, 12*G), want); !ch || tg != 15*G {
		t.Fatalf("left alone before: %d %v", tg, ch)
	}
}

