package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// holdOplock requests a read-write-handle (else read-handle) oplock on p
// and never lets go; close the handle to end it.
// pinned keeps pending oplock requests' buffers alive.
var pinned []any

func holdOplock(t *testing.T, p string) windows.Handle {
	t.Helper()
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, level := range []uint32{1 | 2 | 4, 1 | 4} {
		// The request stays pending until a break: Windows writes its answer
		// into these later, so they live on the heap for good (pinned).
		in := &[3]uint32{1 | 12<<16, level, 1}
		out := &[6]uint32{}
		ev, _ := windows.CreateEvent(nil, 1, 0, nil)
		ov := &windows.Overlapped{HEvent: ev}
		pinned = append(pinned, in, out, ov)
		if err := windows.DeviceIoControl(h, 0x00090240, (*byte)(unsafe.Pointer(&in[0])), 12, (*byte)(unsafe.Pointer(&out[0])), 24, nil, ov); err == windows.ERROR_IO_PENDING {
			return h
		}
	}
	t.Fatalf("no oplock on %s", p)
	return 0
}

func padded(t *testing.T, dir string, size int64) string {
	t.Helper()
	p := filepath.Join(dir, "padded.exe")
	b, _ := os.ReadFile(`C:\Windows\System32\cmd.exe`)
	b[0x80] ^= 0x5a // (not the catalog's copy any more: unsigned)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, size); err != nil { // sparse-ish zeros: cheap to make, slow to hash
		t.Fatal(err)
	}
	return p
}

// A copy of ABA's program is ABA's; a file of another size is never read;
// one that's held or can't be reached safely isn't ABA's.
func TestIsSelf(t *testing.T) {
	exe, _ := os.Executable()
	s := &server{selfExe: exe, cliExe: exe}
	dir := t.TempDir()
	cp := filepath.Join(dir, "aba-test-1.exe")
	b, _ := os.ReadFile(exe)
	os.WriteFile(cp, b, 0o755)
	if !s.IsSelf(exe) || !s.IsSelf(cp) {
		t.Fatal("ABA's program or its copy not recognised")
	}
	big := padded(t, dir, 1536<<20)
	start := time.Now()
	if s.IsSelf(big) {
		t.Fatal("a padded program is ABA's")
	}
	if d := time.Since(start); d > 300*time.Millisecond {
		t.Errorf("IsSelf on a 1.5 GB file took %v: it was read", d)
	}
	h := holdOplock(t, cp)
	defer windows.CloseHandle(h)
	// (Recognised before by its fingerprint, cached; a new copy held from
	// the start can't be read, so it isn't ABA's.)
	cp2 := filepath.Join(dir, "aba-test-2.exe")
	os.WriteFile(cp2, b, 0o755)
	h2 := holdOplock(t, cp2)
	defer windows.CloseHandle(h2)
	start = time.Now()
	if s.IsSelf(cp2) {
		t.Error("a held file was taken for ABA's")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("IsSelf waited %v on an oplock", d)
	}
}

// Signatures and fingerprints before the alert: never waiting on an
// oplock, never hashing gigabytes, never through a link; what couldn't be
// checked is unsigned.
func TestVerifyAndHashSafely(t *testing.T) {
	s := &server{}
	if r := s.verifyFile(`C:\Windows\System32\kernel32.dll`); !r.Valid {
		t.Fatalf("kernel32: %+v", r)
	}
	dir := t.TempDir()
	big := padded(t, dir, 1536<<20)
	start := time.Now()
	r := s.verifyFile(big)
	if d := time.Since(start); d > time.Second {
		t.Errorf("verifying a 1.5 GB unsigned file took %v", d)
	}
	if r.Valid {
		t.Errorf("padded: %+v", r)
	}
	if h := s.hashFile(big); h != "" {
		t.Error("hashed a 1.5 GB file before the alert")
	}
	held := filepath.Join(dir, "held.exe")
	b, _ := os.ReadFile(`C:\Windows\System32\cmd.exe`)
	os.WriteFile(held, b, 0o755)
	hh := holdOplock(t, held)
	defer windows.CloseHandle(hh)
	start = time.Now()
	r = s.verifyFile(held)
	if d := time.Since(start); d > 2*time.Second || r.Valid || !strings.HasPrefix(r.Error, "not checked") {
		t.Errorf("held: %v, %+v", d, r)
	}
	if h := s.hashFile(held); h != "" {
		t.Error("hashed a held file")
	}
}

// A DLL from the program's own folder that isn't signed is found; one
// that's a Windows DLL (catalog-signed copy) isn't.
func TestSideLoaded(t *testing.T) {
	exe, _ := os.Executable()
	dir := filepath.Dir(exe)
	s := &server{}
	signed := filepath.Join(dir, "abaside-signed.dll")
	b, _ := os.ReadFile(`C:\Windows\System32\dwmapi.dll`)
	os.WriteFile(signed, b, 0o644)
	unsigned := filepath.Join(dir, "abaside-unsigned.dll")
	b2 := append([]byte(nil), b...)
	pe := int(b2[0x3c]) | int(b2[0x3d])<<8
	b2[pe+8] ^= 0x5a
	os.WriteFile(unsigned, b2, 0o644)
	defer os.Remove(signed)
	defer os.Remove(unsigned)
	hs, err := windows.LoadLibrary(signed)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.FreeLibrary(hs)
	if dll, unsure := s.sideLoaded(uint32(os.Getpid()), exe); dll != "" || unsure != "" {
		t.Fatalf("with a signed DLL only: %q %q", dll, unsure)
	}
	hu, err := windows.LoadLibrary(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.FreeLibrary(hu)
	if dll, _ := s.sideLoaded(uint32(os.Getpid()), exe); !strings.EqualFold(dll, unsigned) {
		t.Fatalf("found %q, want %q", dll, unsigned)
	}
}

// A stream of ABA's own program shares its identity: never taken for it.
// And a first try at learning ABA's own files that fails is tried again.
func TestIsSelfStreamsAndRetry(t *testing.T) {
	dir := t.TempDir()
	exe, _ := os.Executable()
	b, _ := os.ReadFile(exe)
	own := filepath.Join(dir, "aba.exe")
	s := &server{selfExe: own, cliExe: own} // not there yet
	if s.IsSelf(exe) {
		t.Fatal("ABA's files unknown, yet something was taken for one")
	}
	os.WriteFile(own, b, 0o755)
	if !s.IsSelf(own) {
		t.Fatal("ABA's files weren't learnt once they were there")
	}
	os.WriteFile(own+":x", []byte("MZ evil"), 0o644)
	if s.IsSelf(own + ":x") {
		t.Fatal("a stream of ABA's program was taken for it")
	}
}
