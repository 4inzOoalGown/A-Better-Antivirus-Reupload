package safefile

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLookPlainFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.dll")
	write(t, p, "MZ hello")
	f := Look(p, Options{MaxHash: 1 << 20})
	sum := sha256.Sum256([]byte("MZ hello"))
	if f.Skip != "" || f.SHA256 != hex.EncodeToString(sum[:]) || f.Signature == nil || f.Signature.Signed || f.Size != 8 {
		t.Fatalf("facts = %+v", f)
	}
	if id, _ := paths.FileID(p); f.ID != id {
		t.Errorf("ID %q, paths.FileID %q", f.ID, id)
	}
	if !Exists(p) {
		t.Error("Exists = false")
	}
	// A signed Windows file: checked through the handle (catalog).
	k := Look(`C:\Windows\System32\kernel32.dll`, Options{MaxHash: 64 << 20})
	if k.Signature == nil || !k.Signature.Valid {
		t.Errorf("kernel32.dll: %+v", k)
	}
	if big := Look(p, Options{MaxHash: 4}); big.Skip != SkipBig || big.SHA256 != "" {
		t.Errorf("too big: %+v", big)
	}
	if m := Look(filepath.Join(dir, "nope.dll"), Options{}); !m.Missing || Exists(filepath.Join(dir, "nope.dll")) {
		t.Errorf("missing: %+v", m)
	}
}

// Never another computer, a device or a pipe; never a path that needs folding.
func TestLookNotLocal(t *testing.T) {
	for _, p := range []string{`\\127.0.0.1\c$\Windows\win.ini`, `\\.\pipe\x`, `\\?\C:\Windows\win.ini`, `\\.\C:\Windows\win.ini`,
		`C:\Windows\..\Windows\win.ini`, `C:\Windows\.\win.ini`, `C:\Windows\\win.ini`, `relative.dll`, `C:`, `C:\`} {
		f := Look(p, Options{})
		if f.ID != "" || f.SHA256 != "" || f.Signature != nil {
			t.Errorf("%s: looked at: %+v", p, f)
		}
		if Exists(p) {
			t.Errorf("%s: Exists", p)
		}
	}
}

// A junction anywhere in the path (it could lead to another computer
// through \RPC Control) or a symbolic link at the end: not followed.
func TestLookThroughALink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	os.Mkdir(real, 0o755)
	write(t, filepath.Join(real, "x.dll"), "MZ")
	j := filepath.Join(dir, "j")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", j, real).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	f := Look(filepath.Join(j, "x.dll"), Options{})
	if f.Skip != SkipLink || f.ID != "" || f.SHA256 != "" {
		t.Fatalf("through a junction: %+v", f)
	}
	if Exists(filepath.Join(j, "x.dll")) {
		t.Error("Exists through a junction")
	}
	s := filepath.Join(dir, "s.dll")
	if err := os.Symlink(filepath.Join(real, "x.dll"), s); err == nil {
		if f := Look(s, Options{}); f.SHA256 != "" || f.ID != "" {
			t.Fatalf("a symbolic link: %+v", f)
		}
	}
}

// A hard link to a bait is the bait: recognised by the file, never read.
func TestLookHardLinkToBait(t *testing.T) {
	dir := t.TempDir()
	bait := filepath.Join(dir, "passwords.txt")
	write(t, bait, "secret")
	link := filepath.Join(dir, "innocent.dll")
	if err := os.Link(bait, link); err != nil {
		t.Fatal(err)
	}
	id, _ := paths.FileID(bait)
	f := Look(link, Options{Bait: func(x string) string {
		if x == id {
			return "desktop-passwords"
		}
		return ""
	}})
	if f.Bait != "desktop-passwords" || f.SHA256 != "" || f.Signature != nil {
		t.Fatalf("facts = %+v", f)
	}
}

// A file someone holds an oplock on (a frozen program never lets go): not
// waited for, at once.
func TestLookHeldFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "held.dll")
	write(t, p, "MZ held")
	u, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(u, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	// FSCTL_REQUEST_OPLOCK, read-write-handle: pends until broken, and this
	// test never acknowledges a break.
	type reqIn struct {
		Version, Length uint16
		Level, Flags    uint32
	}
	type reqOut struct {
		Version, Length                 uint16
		Original, Level, Flags, Acc, Sh uint32
	}
	in := reqIn{Version: 1, Length: uint16(unsafe.Sizeof(reqIn{})), Level: 1 | 2 | 4, Flags: 1}
	var out reqOut
	ev, _ := windows.CreateEvent(nil, 1, 0, nil)
	defer windows.CloseHandle(ev)
	ov := windows.Overlapped{HEvent: ev}
	err = windows.DeviceIoControl(h, 0x00090240, (*byte)(unsafe.Pointer(&in)), uint32(unsafe.Sizeof(in)),
		(*byte)(unsafe.Pointer(&out)), uint32(unsafe.Sizeof(out)), nil, &ov)
	if err != windows.ERROR_IO_PENDING {
		t.Fatalf("oplock request: %v", err)
	}
	start := time.Now()
	f := Look(p, Options{MaxHash: 1 << 20})
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Look waited %v on the oplock", d)
	}
	if f.Skip != SkipHeld || f.SHA256 != "" {
		t.Fatalf("facts = %+v", f)
	}
}
