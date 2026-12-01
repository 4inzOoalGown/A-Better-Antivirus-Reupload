package whatsnew

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/netshield"
)

func ids(items []Item) []string {
	out := []string{}
	for _, it := range items {
		out = append(out, it.ID)
	}
	return out
}

var nsOff = Facts{NetShield: &NetShieldFacts{Supported: true, Lists: []Choice{
	{ID: "malware", Label: "Malware, phishing & scams"}, {ID: "ads", Label: "Ads & trackers"}, {ID: "adult", Label: "Adult content"}}}}

func TestItemsAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, it := range Items {
		if it.ID == "" || seen[it.ID] || strings.ContainsAny(it.ID, " \"'<>") {
			t.Errorf("bad or repeated ID %q", it.ID)
		}
		seen[it.ID] = true
		if _, ok := parse(it.Since); !ok {
			t.Errorf("%s: Since %q isn't vX.Y.Z", it.ID, it.Since)
		}
		if it.Title == "" || it.Text == "" || it.Icon == "" {
			t.Errorf("%s: missing words or icon", it.ID)
		}
		all := nsOff
		all.Undo = &UndoFacts{Supported: true}
		if ok, known := applies(it, all); it.When != "" && !known && !ok {
			t.Errorf("%s: condition %q unknown to applies", it.ID, it.When)
		}
		if a := it.Action; a != nil && (a.Kind == "" || a.Label == "") {
			t.Errorf("%s: action without a kind or a label", it.ID)
		}
		if o := it.Open; o != nil && (it.Action != nil || o.Screen == "" || o.Label == "") {
			t.Errorf("%s: open with an action too, or without a screen or a label", it.ID)
		}
	}
}

// The owner's card for people updated from the terminal-only ABA: the app,
// then NetShield with malware and ads ticked.
func TestUpdatedFromOldShowsAppThenNetShield(t *testing.T) {
	show, pass := Due("v0.11.0", State{}, nsOff)
	if got := ids(show); !slices.Equal(got, []string{"app", "netshield"}) || len(pass) != 0 {
		t.Fatalf("show %v pass %v", got, pass)
	}
	a := show[1].Action
	if a == nil || a.Kind != "netshield-list" || a.Arg != "on" || len(a.Choices) != 2 ||
		a.Choices[0].ID != "malware" || !a.Choices[0].On || a.Choices[1].ID != "ads" || !a.Choices[1].On ||
		a.Choices[0].Label != "Malware, phishing & scams" {
		t.Fatalf("netshield action %+v", a)
	}
	// (resolving doesn't change the list itself)
	if Items[1].Action.Choices != nil {
		t.Fatal("Due wrote into Items")
	}
}

func TestConditions(t *testing.T) {
	on := Facts{NetShield: &NetShieldFacts{Supported: true, On: true}}
	none := Facts{NetShield: &NetShieldFacts{Supported: false}}
	for name, tc := range map[string]struct {
		f          Facts
		show, pass []string
	}{
		"netshield on already": {on, []string{"app"}, []string{"netshield"}},
		"no netshield here":    {none, []string{"app"}, []string{"netshield"}},
		"unknown: waits":       {Facts{}, []string{"app"}, nil},
	} {
		show, pass := Due("v0.11.0", State{}, tc.f)
		if !slices.Equal(ids(show), tc.show) || !slices.Equal(pass, tc.pass) {
			t.Errorf("%s: show %v pass %v", name, ids(show), pass)
		}
	}
	if ok, known := applies(Item{When: "from-the-future"}, nsOff); ok || !known {
		t.Error("an unknown condition must never hold")
	}
}

func TestVersionGating(t *testing.T) {
	for _, tc := range []struct {
		version, base string
		want          []string
	}{
		{"v0.10.2", "", []string{}},                   // older than the items
		{"v0.10.3", "", []string{"app", "netshield"}}, // the version they came in
		{"v0.10.3-rc1", "", []string{"app", "netshield"}},
		{"v1.4.0", "", []string{"app", "netshield"}},
		{"dev", "", []string{"app", "netshield"}}, // a development build has everything
		{"v0.12.0", "v0.10.3", []string{}},        // first installed with them: never new
		{"v0.12.0", "v0.11.0", []string{}},
		{"v0.12.0", "v0.10.2", []string{"app", "netshield"}}, // first installed before them
		{"v0.12.0", "garbage", []string{"app", "netshield"}},
		// first installed from a pre-release of the version they came in: still news
		// (what the pre-release itself had is in its seen list)
		{"v0.10.3", "v0.10.3-rc1", []string{"app", "netshield"}},
		{"v0.10.4", "v0.10.4-rc1", []string{}},
		// betas (docs/beta.md): a beta shows its release's items; the release
		// after it still shows what came after the first-install beta
		{"v0.10.3-beta.1", "", []string{"app", "netshield"}},
		{"v0.10.3-beta.2", "v0.10.3-beta.1", []string{"app", "netshield"}},
		{"v0.10.3", "v0.10.3-beta.2", []string{"app", "netshield"}},
		{"v0.11.0-beta.1", "v0.10.3", []string{}},
	} {
		show, _ := Due(tc.version, State{Base: tc.base}, nsOff)
		if got := ids(show); !slices.Equal(got, tc.want) {
			t.Errorf("%s base %q: %v, want %v", tc.version, tc.base, got, tc.want)
		}
	}
	if !reached("v1.0.0", "v0.99.99") || reached("v0.9.9", "v0.10.0") || !hadAtStart("v0.10.3", "v0.10.3") {
		t.Error("compare")
	}
	if hadAtStart("v0.10.3-rc1", "v0.10.3") || !hadAtStart("v0.10.3-rc2", "v0.10.3-rc1") || hadAtStart("v0.10.3-rc1", "v0.10.3-rc2") || !hadAtStart("v0.10.3", "v0.10.3-rc1") || !hadAtStart("v0.10.3-rc10", "v0.10.3-rc2") {
		t.Error("pre-release compare")
	}
	if hadAtStart("v0.11.0-beta.1", "v0.11.0") || !hadAtStart("v0.11.0-beta.10", "v0.11.0-beta.2") || hadAtStart("v0.11.0-beta.2", "v0.11.0-beta.10") || !hadAtStart("v0.11.0", "v0.11.0-beta.3") {
		t.Error("beta compare")
	}
	// A pre-release first install keeps its exact version.
	p := filepath.Join(t.TempDir(), "w.json")
	MarkFreshAt(p, "v0.11.0-rc1", time.Now())
	if b := LoadAt(p).Base; b != "v0.11.0-rc1" {
		t.Errorf("base %q", b)
	}
}

func TestSeenListRemembers(t *testing.T) {
	p := filepath.Join(t.TempDir(), "whats-new.json")
	if st := LoadAt(p); st.Base != "" || len(st.Seen) != 0 {
		t.Fatalf("no file: %+v", st)
	}
	// Unknown IDs are ignored; order is Items'; each once.
	if err := MarkSeenAt(p, []string{"netshield", "format-c", "netshield"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	st := LoadAt(p)
	if !slices.Equal(st.Seen, []string{"netshield"}) {
		t.Fatalf("seen %v", st.Seen)
	}
	show, _ := Due("v0.11.0", st, nsOff)
	if !slices.Equal(ids(show), []string{"app"}) {
		t.Fatalf("after netshield was seen: %v", ids(show))
	}
	MarkSeenAt(p, []string{"app"}, time.Now())
	if show, _ := Due("v0.11.0", LoadAt(p), nsOff); len(show) != 0 {
		t.Fatalf("all seen, still shows %v", ids(show))
	}
	if fi, err := os.Stat(p); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("file %v %v", fi, err)
	}
	if _, err := os.Lstat(p + ".tmp"); err == nil {
		t.Fatal("temp file left behind")
	}
	// Nothing known: no file is written.
	q := filepath.Join(t.TempDir(), "whats-new.json")
	MarkSeenAt(q, []string{"bogus"}, time.Now())
	if _, err := os.Lstat(q); err == nil {
		t.Fatal("unknown IDs alone wrote a file")
	}
}

// A first install (with its welcome tour) never gets "What's new" for what
// the tour shows.
func TestFreshInstallSeesNothing(t *testing.T) {
	p := filepath.Join(t.TempDir(), "whats-new.json")
	if err := MarkFreshAt(p, "v0.11.0", time.Now()); err != nil {
		t.Fatal(err)
	}
	st := LoadAt(p)
	if st.Base != "v0.11.0" || !slices.Equal(st.Seen, IDs()) {
		t.Fatalf("%+v", st)
	}
	for _, v := range []string{"v0.11.0", "v0.12.0", "dev"} {
		if show, pass := Due(v, st, nsOff); len(show) != 0 || len(pass) != 0 {
			t.Errorf("%s: fresh install shows %v", v, ids(show))
		}
	}
	// A development build's install: no base, but everything it knew is seen.
	MarkFreshAt(p, "dev", time.Now())
	if st := LoadAt(p); st.Base != "" || !slices.Equal(st.Seen, IDs()) {
		t.Fatalf("dev: %+v", st)
	}
	// An item from a later release still shows after the update.
	old := Items
	t.Cleanup(func() { Items = old })
	MarkFreshAt(p, "v0.11.0", time.Now())
	Items = append(slices.Clone(old), Item{ID: "later", Since: "v0.13.0", Icon: "x", Title: "t", Text: "x"})
	if show, _ := Due("v0.13.0", LoadAt(p), nsOff); !slices.Equal(ids(show), []string{"later"}) {
		t.Fatalf("later item: %v", ids(show))
	}
}

func TestBrokenFileCountsAsSeen(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"garbage": "not json",
		"big":     `{"seen":[],"pad":"` + strings.Repeat("x", maxFile) + `"}`,
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o600)
		if show, _ := Due("v0.11.0", LoadAt(p), nsOff); len(show) != 0 {
			t.Errorf("%s: shows %v", name, ids(show))
		}
	}
	d := filepath.Join(dir, "folder")
	os.Mkdir(d, 0o700)
	if show, _ := Due("v0.11.0", LoadAt(d), nsOff); len(show) != 0 {
		t.Error("a folder in its place brings the card")
	}
	// Junk IDs in a good file are dropped.
	p := filepath.Join(dir, "junk")
	os.WriteFile(p, []byte(`{"seen":["../x","app","app"]}`), 0o600)
	if st := LoadAt(p); !slices.Equal(st.Seen, []string{"app"}) {
		t.Errorf("junk: %v", st.Seen)
	}
}

func TestLinkIsNotFollowed(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere.json")
	os.WriteFile(target, []byte(`{"seen":[]}`), 0o600)
	p := filepath.Join(dir, "whats-new.json")
	if err := os.Symlink(target, p); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if show, _ := Due("v0.11.0", LoadAt(p), nsOff); len(show) != 0 {
		t.Fatalf("a link was read: %v", ids(show))
	}
	// Nor written through.
	MarkSeenAt(p, []string{"app"}, time.Now())
	MarkFreshAt(p, "v0.11.0", time.Now())
	if b, _ := os.ReadFile(target); string(b) != `{"seen":[]}` {
		t.Fatalf("wrote through the link: %s", b)
	}
}

var updateFixture = flag.Bool("update", false, "write the page's fixture (internal/appapi/testdata/whatsnew.json) again")

// The page's tests (cmd/aba-app/uitest) show the card from this fixture:
// what Info().whatsNew holds for someone updated from the terminal-only ABA
// with NetShield and ransomware undo off. It is made from Items, so the
// mock never drifts.
func TestPageFixture(t *testing.T) {
	f := Facts{NetShield: &NetShieldFacts{Supported: true}, Undo: &UndoFacts{Supported: true}}
	for _, c := range netshield.Categories {
		f.NetShield.Lists = append(f.NetShield.Lists, Choice{ID: c.ID, Label: c.Label})
	}
	show, _ := Due("v0.11.0", State{}, f)
	got, err := json.MarshalIndent(show, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	file := filepath.Join("..", "appapi", "testdata", "whatsnew.json")
	if *updateFixture {
		if err := os.WriteFile(file, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%v (write it with go test -update)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Errorf("%s is out of date: go test ./internal/whatsnew -update", file)
	}
}

// The welcome tour and "What's new" never come up together; what doesn't
// apply is remembered as seen.
func TestCardNeverWithTheTour(t *testing.T) {
	p := filepath.Join(t.TempDir(), "whats-new.json")
	ns := &NetShieldFacts{Supported: true, Lists: nsOff.NetShield.Lists}
	if show := CardAt(p, "v0.11.0", true, ns, time.Now()); len(show) != 0 {
		t.Fatalf("with the tour: %v", ids(show))
	}
	if _, err := os.Lstat(p); err == nil {
		t.Fatal("the tour's turn wrote the seen list")
	}
	on := &NetShieldFacts{Supported: true, On: true}
	if show := CardAt(p, "v0.11.0", false, on, time.Now()); !slices.Equal(ids(show), []string{"app"}) {
		t.Fatalf("NetShield on: %v", ids(show))
	}
	if st := LoadAt(p); !slices.Equal(st.Seen, []string{"netshield"}) {
		t.Fatalf("passed over, not remembered: %v", st.Seen)
	}
	if show := CardAt(p, "v0.11.0", false, nil, time.Now()); !slices.Equal(ids(show), []string{"app"}) {
		t.Fatalf("settings unreadable: %v", ids(show))
	}
}

// Ransomware undo is told about on an updated PC where it works and is off;
// where it's on or can't work it passes quietly; unknown, it waits.
func TestUndoItem(t *testing.T) {
	f := nsOff
	f.Undo = &UndoFacts{Supported: true}
	show, _ := Due("v0.11.0", State{}, f)
	if got := ids(show); !slices.Equal(got, []string{"app", "netshield", "undo"}) {
		t.Fatalf("show %v", got)
	}
	// Told about, never turned on from the card: its only button opens
	// Settings › Undo.
	if it := show[2]; it.Action != nil || it.Open == nil || it.Open.Screen != "settings" || it.Open.Tab != "undo" {
		t.Fatalf("undo item: action %+v, open %+v", it.Action, it.Open)
	}
	for _, u := range []*UndoFacts{{Supported: true, On: true}, {Supported: false}} {
		f.Undo = u
		show, pass := Due("v0.11.0", State{}, f)
		if slices.Contains(ids(show), "undo") || !slices.Contains(pass, "undo") {
			t.Errorf("%+v: show %v pass %v", u, ids(show), pass)
		}
	}
	f.Undo = nil
	show, pass := Due("v0.11.0", State{}, f)
	if slices.Contains(ids(show), "undo") || slices.Contains(pass, "undo") {
		t.Errorf("unknown: show %v pass %v", ids(show), pass)
	}
}
