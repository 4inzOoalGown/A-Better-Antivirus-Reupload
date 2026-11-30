package undo

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A restored file gets its copy's read-only and hidden marks back.
func TestSetAttrs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.txt"), []byte("x"), 0o644)
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	f, err := r.OpenFile("a.txt", os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := uint32(windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_ARCHIVE)
	if err := setAttrs(f, want); err != nil {
		t.Fatal(err)
	}
	f.Close()
	p, _ := windows.UTF16PtrFromString(filepath.Join(dir, "a.txt"))
	got, err := windows.GetFileAttributes(p)
	if err != nil {
		t.Fatal(err)
	}
	if got&keepAttrs != want {
		t.Errorf("attributes %#x, want %#x", got, want)
	}
	windows.SetFileAttributes(p, windows.FILE_ATTRIBUTE_NORMAL)
}
