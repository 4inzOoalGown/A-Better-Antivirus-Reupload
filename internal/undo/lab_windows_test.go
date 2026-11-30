package undo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLabShadowCopies makes, reads and deletes a real shadow copy. Only in a
// throwaway VM, as an administrator: ABA_UNDO_LAB=1.
func TestLabShadowCopies(t *testing.T) {
	if os.Getenv("ABA_UNDO_LAB") != "1" {
		t.Skip("ABA_UNDO_LAB=1 only (a throwaway VM, as administrator)")
	}
	sys := Sys()
	if err := sys.Supported(); err != nil {
		t.Fatal(err)
	}
	dir := `C:\lab\rutest`
	os.MkdirAll(dir, 0o755)
	f := filepath.Join(dir, "x.txt")
	os.WriteFile(f, []byte("before the copy"), 0o644)
	vol, err := sys.VolumeOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("volume %s", vol)
	sp, err := sys.Space(vol)
	t.Logf("space before: %+v err %v", sp, err)
	others, err := sys.List(vol)
	if err != nil {
		t.Fatal("list:", err)
	}
	t.Logf("%d copies before", len(others))
	for _, c := range others {
		t.Logf("  other %s %s %s", c.ID, c.Created.Local().Format(time.DateTime), c.Device)
	}
	ch, err := sys.Limit(vol, sp.Total/10)
	t.Logf("limit: %+v err %v", ch, err)
	sp2, _ := sys.Space(vol)
	t.Logf("space after limit: %+v", sp2)
	start := time.Now()
	c, err := sys.Create(vol)
	if err != nil {
		t.Fatal("create:", err)
	}
	t.Logf("made %s at %s device %s in %v", c.ID, c.Created.Local().Format(time.DateTime), c.Device, time.Since(start))
	if c.Device == "" || c.Created.IsZero() {
		t.Fatalf("copy without device or time: %+v", c)
	}
	os.WriteFile(f, []byte("after the copy, scrambled"), 0o644)
	if sys.Gone(c) {
		t.Fatal("gone right after it was made")
	}
	all, err := sys.List(vol)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range all {
		found = found || strings.EqualFold(x.ID, c.ID)
	}
	if !found {
		t.Fatalf("not listed: %+v", all)
	}
	rd, err := sys.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	p := rd.Path(f)
	t.Logf("copy path %s", p)
	in, err := openRead(p)
	if err != nil {
		t.Fatal("open in copy:", err)
	}
	b := make([]byte, 100)
	n, _ := in.Read(b)
	in.Close()
	if string(b[:n]) != "before the copy" {
		t.Fatalf("copy has %q", b[:n])
	}
	ms, err := listDir(rd.Path(dir))
	if err != nil || len(ms) == 0 {
		t.Fatalf("listing in the copy: %v %v", ms, err)
	}
	for _, m := range ms {
		t.Logf("  %s size %d mod %v change %v birth %v skip %q", m.Name, m.Size, m.Mod, m.Change, m.Birth, m.Skip)
		if m.Change.IsZero() {
			t.Error("no change time")
		}
	}
	live, _ := listDir(`C:\Users`)
	for _, m := range live {
		t.Logf("  C:\\Users\\%s dir %v skip %q", m.Name, m.Dir, m.Skip)
	}
	sp3, _ := sys.Space(vol)
	t.Logf("space with the copy: %+v", sp3)
	if err := sys.Delete(c); err != nil {
		t.Fatal("delete:", err)
	}
	for i := 0; i < 20 && !sys.Gone(c); i++ {
		time.Sleep(250 * time.Millisecond)
	}
	if !sys.Gone(c) {
		t.Error("still there after delete")
	}
	after, _ := sys.List(vol)
	if len(after) != len(others) {
		t.Errorf("others changed: %d before, %d after", len(others), len(after))
	}
	for _, o := range others {
		ok := false
		for _, a := range after {
			ok = ok || a.ID == o.ID
		}
		if !ok {
			t.Errorf("someone else's copy %s is gone", o.ID)
		}
	}
	if ch != nil {
		t.Logf("unlimit: %v", sys.Unlimit(*ch))
		sp4, _ := sys.Space(vol)
		t.Logf("space after unlimit: %+v", sp4)
	}
	t.Logf("service problem: %q", ServiceProblem())
}
