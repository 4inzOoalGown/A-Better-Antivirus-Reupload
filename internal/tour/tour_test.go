package tour

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestWriteLeftClear(t *testing.T) {
	p := filepath.Join(t.TempDir(), "welcome-tour.json")
	if LeftAt(p) != nil {
		t.Fatal("no file: nothing left")
	}
	// Unknown items are dropped, the order is the tour's, each once.
	if err := WriteAt(p, []string{"updates", "bogus", Phone, NetShield, Phone}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := LeftAt(p); !slices.Equal(got, []string{Phone, NetShield, Updates}) {
		t.Fatalf("left %v", got)
	}
	// Nothing left: no file at all.
	for _, l := range [][]string{{"bogus"}, {Updates}, nil} {
		if err := WriteAt(p, l, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%v: a tour with nothing to ask leaves a file: %v", l, err)
		}
	}
	if err := WriteAt(p, Items, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := ClearAt(p); err != nil || LeftAt(p) != nil {
		t.Fatalf("clear: %v, left %v", err, LeftAt(p))
	}
	if err := ClearAt(p); err != nil {
		t.Fatalf("clearing twice: %v", err)
	}
}

func TestLeftIgnoresJunk(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"garbage": "not json",
		"empty":   `{"left":[]}`,
		"unknown": `{"left":["format-c"]}`,
		"updates": `{"left":["updates"]}`,
		"big":     `{"left":["phone"],"pad":"` + string(make([]byte, 5000)) + `"}`,
	} {
		p := filepath.Join(dir, name)
		os.WriteFile(p, []byte(body), 0o600)
		if l := LeftAt(p); l != nil {
			t.Errorf("%s: left %v", name, l)
		}
	}
	// A folder in its place isn't a tour either.
	d := filepath.Join(dir, "folder")
	os.Mkdir(d, 0o700)
	if LeftAt(d) != nil {
		t.Error("a folder counts as a tour")
	}
}

// Ransomware undo was a tour item once (an install from then may have left
// "undo" in the file): it's dropped, never asked and never owed; a file
// with nothing else worth a tour is no tour at all.
func TestOldUndoIsNeverOwed(t *testing.T) {
	if slices.Contains(Items, "undo") {
		t.Fatal("ransomware undo is offered by the tour: it's turned on in Settings › Undo only")
	}
	dir := t.TempDir()
	for body, want := range map[string][]string{
		`{"left":["phone","undo","netshield","updates"]}`: {Phone, NetShield, Updates},
		`{"left":["undo","updates"]}`:                     nil,
		`{"left":["undo"]}`:                               nil,
	} {
		p := filepath.Join(dir, "welcome-tour.json")
		os.WriteFile(p, []byte(body), 0o600)
		if got := LeftAt(p); !slices.Equal(got, want) {
			t.Errorf("%s: left %v, want %v", body, got, want)
		}
	}
	// Written again (the tour's SetupLeft), "undo" doesn't come back.
	p := filepath.Join(dir, "again.json")
	if err := WriteAt(p, []string{"undo", Updates}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("undo alone left a tour: %v", err)
	}
}
