package autopsy

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A stealer that stages its loot as hard links to the files it took: under
// NoBaitReads, a link to a bait is recognised by file identity and never
// listed (so never checksummed or copied); a different file of the same
// size is.
func TestStagedHardLinkToABaitIsLeftUnopened(t *testing.T) {
	root := t.TempDir()
	bait := filepath.Join(root, "Edge", "Default", "Login Data")
	write(t, bait, []byte("fake logins"))
	stage := filepath.Join(root, "Temp", "loot")
	if err := os.MkdirAll(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(stage, "a.db")
	if err := os.Link(bait, link); err != nil {
		t.Skip("no hard links here:", err)
	}
	other := filepath.Join(stage, "b.db")
	write(t, other, []byte("other bytes"))
	twin := newBaitTwins(map[string]string{bait: "Edge"}).is
	if !twin(link) || twin(other) {
		t.Fatalf("twin(link)=%v twin(other)=%v", twin(link), twin(other))
	}
	staged, _, _ := findStaged([]Dir{{Path: stage, Depth: 0}}, time.Time{}, map[string]bool{bait: true}, "", nil, twin)
	if len(staged) != 1 || staged[0].Path != other {
		t.Fatalf("staged: %+v", staged)
	}
}
