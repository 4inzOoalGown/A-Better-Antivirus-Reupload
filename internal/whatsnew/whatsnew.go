// Package whatsnew is the ABA app's "What's new" card: a short, one-time
// card the first time the app opens after an update, about what that update
// brought. A first install never gets one (the welcome tour shows the app
// as it is); someone updated from an older version gets each item once.
//
// Adding an item for a release: append it to Items with a new ID, the
// version it ships in (Since), its words, and if it offers something to
// turn on, an Action (one of the app's existing Act kinds, with a fixed
// argument), or for something people should decide about in Settings
// themselves, an Open (the place in the app its button opens). When, if set, is a condition from this file (add one to
// Facts and applies when nothing fits). IDs are forever: never reuse or
// rename one (a PC that saw it remembers it by its ID).
//
// What a PC has seen is in paths.WhatsNewFile, in the admin-only data
// folder (like the welcome tour's file): nothing running as the person can
// bring the card back, or keep it away. The page can only add IDs from
// Items to it.
package whatsnew

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Item is one thing to tell people about.
type Item struct {
	ID    string `json:"id"`
	Since string `json:"since"` // the first version that has it (vX.Y.Z)
	// What the card shows: a 3D icon (the page's icon names) and its color
	// (a color name the page knows: green, ice, amber, red), a small line
	// above the title, the title and a sentence or two.
	Icon   string `json:"icon"`
	Color  string `json:"color"`
	Kicker string `json:"kicker"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	Note   string `json:"note,omitempty"` // small print under it, optional
	// Points: a quick look around (each a place in the app), optional.
	Points []Point `json:"points,omitempty"`
	// Action: what "Turn on" does, optional (nothing turns on unless it's
	// clicked).
	Action *Action `json:"action,omitempty"`
	// Open: what its button opens instead, optional: for something people
	// should decide about themselves in the app, never turned on from the
	// card (ransomware undo uses disk space). Not with an Action.
	Open *Place `json:"open,omitempty"`
	// When: only show it if this holds (a When* condition); "" always.
	When string `json:"-"`
}

// Point is one place in the app, for a quick look around.
type Point struct {
	Icon   string `json:"icon"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	Screen string `json:"screen"` // the screen it is (the page opens it when clicked)
}

// Place is a place in the app, for an item's button.
type Place struct {
	Screen string `json:"screen"`        // the screen (the page's names: settings, ...)
	Tab    string `json:"tab,omitempty"` // its tab (Settings' tab names: undo, ...)
	Label  string `json:"label"`         // the button ("Open Settings › Undo")
}

// Action is one of the app's Act kinds (appapi.Act*) with a fixed argument,
// run for each choice ticked (or once, with no ID, when there are no
// choices). The page runs it through the app's ordinary Act, which checks
// everything as it does for any click.
type Action struct {
	Kind  string `json:"kind"`
	Arg   string `json:"arg"`
	Label string `json:"label"` // the button ("Turn on")
	Done  string `json:"done"`  // said once it worked
	// Choices are filled in for this PC (Resolve); the static list holds
	// only their IDs, all ticked to begin with.
	Choices []Choice `json:"choices,omitempty"`
	choose  []string
}

// Choice is one thing the action can be run for (one NetShield list).
type Choice struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	On    bool   `json:"on"` // ticked to begin with
}

// Conditions (Item.When).
const (
	// WhenNetShieldOff: NetShield works on this system and is off.
	WhenNetShieldOff = "netshield-off"
	// WhenUndoOff: ransomware undo works on this system and is off.
	WhenUndoOff = "undo-off"
)

// Facts is what conditions and choices are decided from, as the app found
// this PC. A nil part is unknown: an item that depends on it waits (it is
// neither shown nor counted as seen).
type Facts struct {
	NetShield *NetShieldFacts
	Undo      *UndoFacts
}

// UndoFacts is ransomware undo on this PC.
type UndoFacts struct {
	Supported bool
	On        bool
}

// NetShieldFacts is NetShield on this PC.
type NetShieldFacts struct {
	Supported bool
	On        bool
	Lists     []Choice // every list there is (On: it's on now)
}

// Items is every item, oldest first (the card shows them in this order).
var Items = []Item{
	{
		ID: "app", Since: "v0.10.3", Icon: "shield", Color: "green",
		Kicker: "New", Title: "ABA has an app now",
		Text: "Everything ABA does, in one window: what it caught and why, your baits, and every setting. The terminal still works as before, and your settings came along.",
		Points: []Point{
			{Icon: "home", Title: "Home", Text: "Are you protected? The safe test is one click away.", Screen: "home"},
			{Icon: "history", Title: "History", Text: "Every catch, with its full report.", Screen: "history"},
			{Icon: "hook", Title: "Baits", Text: "The fakes ABA planted for stealers.", Screen: "baits"},
			{Icon: "sliders", Title: "Settings", Text: "Every setting the terminal has, and more.", Screen: "settings"},
		},
	},
	{
		ID: "netshield", Since: "v0.10.3", Icon: "netshield", Color: "green", When: WhenNetShieldOff,
		Kicker: "New: NetShield", Title: "Block bad sites",
		Text: "NetShield keeps every app on this PC away from sites on public block lists. If ABA ever stops, your internet works as before. It stays off unless you turn it on.",
		Note: "More lists, such as telemetry, adult sites and gambling, are in Settings › NetShield.",
		Action: &Action{Kind: "netshield-list", Arg: "on", Label: "Turn on", Done: "NetShield is on.",
			choose: []string{"malware", "ads"}},
	},
	{
		// Only told about, never turned on from here: it uses disk space, so
		// it's for each person to decide in Settings (owner, 2026-12-01).
		ID: "undo", Since: "v0.10.3", Icon: "history", Color: "ice", When: WhenUndoOff,
		Kicker: "New: ransomware undo", Title: "Get your files back after ransomware",
		Text: "If you turn it on, ABA has the system keep a copy of your disk every few hours. If ABA ever stops ransomware, it shows which of your files the attack changed and puts them back as they were. It's off: it uses disk space, so turn it on in Settings › Undo if you want it.",
		Note: "Windows: at most 3% of the disk; Mac: copies kept a day.",
		Open: &Place{Screen: "settings", Tab: "undo", Label: "Open Settings › Undo"},
	},
}

// Known reports whether id is an item's.
func Known(id string) bool {
	return slices.ContainsFunc(Items, func(it Item) bool { return it.ID == id })
}

// IDs is every item's ID.
func IDs() []string {
	out := make([]string, len(Items))
	for i, it := range Items {
		out[i] = it.ID
	}
	return out
}

// State is what a PC remembers.
type State struct {
	// Base: the version a first install put here. Whatever came in that
	// version or before was never new to this person.
	Base string `json:"base,omitempty"`
	// Seen: the items shown (or passed over: see Due) here.
	Seen []string  `json:"seen"`
	At   time.Time `json:"at"`
}

// maxFile is the most a whats-new.json may hold (a long list of IDs is a
// few hundred bytes).
const maxFile = 16 << 10

// Load is what the PC remembers. No file: nothing seen (an install from
// before there was one). A link is not followed, and anything else that
// can't be read counts as everything seen: a broken file never brings the
// card up again and again (the card is a convenience, never in the way).
func Load() State { return LoadAt(paths.WhatsNewFile()) }

// LoadAt is Load from path.
func LoadAt(path string) State {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return State{}
	}
	all := State{Seen: IDs()}
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return all
	}
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return all
	}
	var st State
	if json.Unmarshal(b, &st) != nil {
		return all
	}
	st.Seen = clean(st.Seen)
	return st
}

// clean keeps the known IDs of ids, each once, in Items' order.
func clean(ids []string) []string {
	out := []string{}
	for _, it := range Items {
		if slices.Contains(ids, it.ID) {
			out = append(out, it.ID)
		}
	}
	return out
}

// MarkSeen remembers ids (unknown ones are ignored) as seen.
func MarkSeen(ids []string) error { return MarkSeenAt(paths.WhatsNewFile(), ids, time.Now()) }

// MarkSeenAt is MarkSeen for path.
func MarkSeenAt(path string, ids []string, now time.Time) error {
	ids = clean(ids)
	if len(ids) == 0 {
		return nil
	}
	st := LoadAt(path)
	n := len(st.Seen)
	st.Seen = clean(append(st.Seen, ids...))
	if len(st.Seen) == n {
		return nil // nothing new to remember
	}
	return writeAt(path, st, now)
}

// MarkFresh is for a first install of version: nothing up to it is new to
// this person (the welcome tour shows the app as it is).
func MarkFresh(version string) error { return MarkFreshAt(paths.WhatsNewFile(), version, time.Now()) }

// MarkFreshAt is MarkFresh for path.
func MarkFreshAt(path, version string, now time.Time) error {
	base := ""
	if _, ok := parse(version); ok {
		base = version
	}
	return writeAt(path, State{Base: base, Seen: IDs()}, now)
}

// Forget removes the file (uninstall: a new install starts afresh).
func Forget() error {
	if err := os.Remove(paths.WhatsNewFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func writeAt(path string, st State, now time.Time) error {
	st.At = now.UTC()
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	// (a link or anything else in its place is replaced, never written through)
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// Due is what the card shows now, running version, and what to count as
// seen without showing it: items whose condition doesn't hold here (NetShield
// is on already, or this system has none). Items that came with the first
// install (Base), are newer than this version, or were seen don't count.
func Due(version string, st State, f Facts) (show []Item, pass []string) {
	show = []Item{}
	for _, it := range Items {
		if slices.Contains(st.Seen, it.ID) || !reached(version, it.Since) || hadAtStart(st.Base, it.Since) {
			continue
		}
		switch ok, known := applies(it, f); {
		case !known:
			continue
		case !ok:
			pass = append(pass, it.ID)
			continue
		}
		show = append(show, resolve(it, f))
	}
	return show, pass
}

// applies is whether it's condition holds, and whether that's known.
func applies(it Item, f Facts) (ok, known bool) {
	switch it.When {
	case "":
		return true, true
	case WhenNetShieldOff:
		if f.NetShield == nil {
			return false, false
		}
		return f.NetShield.Supported && !f.NetShield.On, true
	case WhenUndoOff:
		if f.Undo == nil {
			return false, false
		}
		return f.Undo.Supported && !f.Undo.On, true
	}
	return false, true // a condition this build doesn't know never holds
}

// resolve fills in it's choices for this PC: the lists it names that are
// here, with their names, ticked.
func resolve(it Item, f Facts) Item {
	if it.Action == nil {
		return it
	}
	a := *it.Action
	a.Choices = nil
	if a.Kind == "netshield-list" && f.NetShield != nil {
		for _, id := range a.choose {
			if i := slices.IndexFunc(f.NetShield.Lists, func(c Choice) bool { return c.ID == id }); i >= 0 {
				a.Choices = append(a.Choices, Choice{ID: id, Label: f.NetShield.Lists[i].Label, On: true})
			}
		}
	}
	it.Action = &a
	return it
}

// reached: version is since or newer. A build without a release version
// (a development build) has everything.
func reached(version, since string) bool {
	v, ok := parse(version)
	if !ok {
		return true
	}
	s, ok := parse(since)
	return !ok || cmp(v, s) >= 0
}

// hadAtStart: the first install's version base had since already. A
// pre-release comes before its release (v0.11.0-rc1 < v0.11.0): an item
// added to v0.11.0 after that pre-release is still news to it. (What the
// pre-release itself had is in the seen list.)
func hadAtStart(base, since string) bool {
	b, ok := parse(base)
	if !ok {
		return false
	}
	s, ok := parse(since)
	if !ok {
		return false
	}
	if c := cmp(b, s); c != 0 {
		return c > 0
	}
	return !prerelease(base) || prerelease(since) && preCmp(preTag(base), preTag(since)) >= 0
}

// preCmp compares pre-release tags, numbers as numbers (rc10 after rc2).
func preCmp(a, b string) int {
	split := func(t string) (string, int, bool) {
		i := len(t)
		for i > 0 && t[i-1] >= '0' && t[i-1] <= '9' {
			i--
		}
		n, err := strconv.Atoi(t[i:])
		return t[:i], n, err == nil
	}
	pa, na, oka := split(a)
	pb, nb, okb := split(b)
	if oka && okb && pa == pb {
		return cmp([3]int{na}, [3]int{nb})
	}
	return strings.Compare(a, b)
}

func prerelease(v string) bool { return preTag(v) != "" }

// preTag is v's pre-release part ("rc1" of v1.2.3-rc1), "" for a release.
func preTag(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		return v[i+1:]
	}
	return ""
}

// parse reads vX.Y.Z (a pre-release such as v1.2.3-rc1 counts as v1.2.3
// here: running one shows that release's items; see hadAtStart for the
// first install's version).
func parse(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func cmp(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Card is what the app's "What's new" card shows now, for running version
// (the app's Info): nothing while the welcome tour is owed (it shows the app
// as it is; once it's done, everything up to now counts as seen). What
// doesn't apply here (NetShield is on already, or this system has none) is
// remembered as seen without being shown, so it isn't news later either.
func Card(version string, welcome bool, ns *NetShieldFacts) []Item {
	return CardAt(paths.WhatsNewFile(), version, welcome, ns, time.Now())
}

// CardFor is Card with everything the conditions are decided from.
func CardFor(version string, welcome bool, f Facts) []Item {
	return cardAt(paths.WhatsNewFile(), version, welcome, f, time.Now())
}

// CardAt is Card with the seen list at path.
func CardAt(path, version string, welcome bool, ns *NetShieldFacts, now time.Time) []Item {
	return cardAt(path, version, welcome, Facts{NetShield: ns}, now)
}

func cardAt(path, version string, welcome bool, f Facts, now time.Time) []Item {
	if welcome {
		return []Item{}
	}
	show, pass := Due(version, LoadAt(path), f)
	MarkSeenAt(path, pass, now) // (best effort: if it fails, it's passed over again next time)
	return show
}
