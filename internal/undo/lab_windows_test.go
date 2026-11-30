package undo

import (
	"unsafe"

	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLabShadowCopies makes, reads and deletes a real shadow copy, and
// checks every other copy is left as it was. Only in a throwaway VM or on
// CI's runner, as an administrator: ABA_UNDO_LAB=1.
func TestLabShadowCopies(t *testing.T) {
	if os.Getenv("ABA_UNDO_LAB") != "1" {
		t.Skip("ABA_UNDO_LAB=1 only (a throwaway VM, as administrator)")
	}
	sys := Sys()
	if err := sys.Supported(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(os.TempDir(), "aba-undo-lab")
	os.MkdirAll(dir, 0o755)
	defer os.RemoveAll(dir)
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
	target, change, ch := FitLimit(nil, sp, sp.Total/10)
	t.Logf("fit: %d %v %+v", target, change, ch)
	if os.Getenv("ABA_UNDO_LAB_CHANGE") == "1" {
		err := withCOM(func() error {
			diff, err := diffMgmt()
			if err != nil {
				return err
			}
			defer diff.release()
			vp, _ := windows.UTF16PtrFromString(vol)
			_, err = diff.call(diffChangeDiffAreaMaximumSize, uintptr(unsafe.Pointer(vp)), uintptr(unsafe.Pointer(vp)), uintptr(sp.Total/10))
			return err
		})
		t.Logf("change without an association: %v", err)
	}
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
	if ms, err := listDir(dir); err != nil || len(ms) == 0 {
		t.Errorf("listing the live folder: %v %v", ms, err)
	}
	for _, n := range []int{4096, 16 << 10, 64 << 10} {
		listBuf = n
		ms, err := listDir(rd.Path(dir))
		t.Logf("buffer %d: %d entries, err %v", n, len(ms), err)
	}
	listBuf = 16 << 10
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
		p, _ := windows.UTF16PtrFromString(c.Device + `\`)
		a, err := windows.GetFileAttributes(p)
		t.Errorf("still there after delete: attrs %x err %v (%d)", a, err, err)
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

	t.Logf("service problem: %q", ServiceProblem())
	if os.Getenv("ABA_UNDO_LAB_CLEAN") == "1" {
		for _, o := range others {
			t.Logf("deleting the lab's own leftover %s: %v", o.ID, sys.Delete(o))
		}
	}
}
