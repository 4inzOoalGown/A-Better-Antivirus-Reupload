package safefile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// split takes p apart into its drive's root ("C:\") and the rest
// ("Users\bob\x.dll"), when p is a plain path on a drive with nothing to
// fold away ("..", ".", "\\" twice). Anything else isn't looked at.
func split(p string) (root, rest string, ok bool) {
	if len(p) < 4 || p[1] != ':' || p[2] != '\\' || !(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') {
		return "", "", false
	}
	rest = p[3:]
	for _, part := range strings.Split(rest, `\`) {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "/*?\"<>|") {
			return "", "", false
		}
	}
	return p[:3], rest, true
}

// rootOf opens a local drive's root folder (not a network drive's: the
// service's drive letters are the machine's own, but an administrator can
// map one).
func rootOf(root string) (windows.Handle, error) {
	r, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, err
	}
	switch windows.GetDriveType(r) {
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE:
	default:
		return 0, errors.New("not a local drive")
	}
	return windows.CreateFile(r, windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

// sqos: a pipe that got past everything else could only identify ABA, never
// act as it.
var sqos = windows.SECURITY_QUALITY_OF_SERVICE{
	Length:             uint32(unsafe.Sizeof(windows.SECURITY_QUALITY_OF_SERVICE{})),
	ImpersonationLevel: windows.SecurityIdentification,
}

// ntOpen opens name relative to dir (an empty name: dir itself again),
// following no link on the way, never waiting on an oplock.
func ntOpen(dir windows.Handle, name string, access uint32) (windows.Handle, error) {
	us, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	q := sqos
	oa := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: dir,
		ObjectName:    us,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		SecurityQoS:   &q,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access|windows.SYNCHRONIZE, &oa, &iosb, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_COMPLETE_IF_OPLOCKED|windows.FILE_OPEN_REPARSE_POINT,
		0, 0)
	if errors.Is(err, windows.STATUS_OPLOCK_BREAK_IN_PROGRESS) {
		// Opened, but someone holds an oplock on it: reading would wait for
		// them, maybe forever (a frozen program never lets go).
		windows.CloseHandle(h)
		return 0, errHeld
	}
	if err != nil {
		return 0, err
	}
	return h, nil
}

var errHeld = errors.New("held under an oplock")

// open opens path for its attributes: the first step of a look.
func open(path string) (h windows.Handle, fi windows.ByHandleFileInformation, skip string, missing bool) {
	root, rest, ok := split(path)
	if !ok {
		return 0, fi, SkipRemote, false
	}
	r, err := rootOf(root)
	if err != nil {
		return 0, fi, SkipRemote, false
	}
	defer windows.CloseHandle(r)
	h, err = ntOpen(r, rest, windows.FILE_READ_ATTRIBUTES)
	switch {
	case errors.Is(err, windows.STATUS_REPARSE_POINT_ENCOUNTERED):
		return 0, fi, SkipLink, false
	case errors.Is(err, errHeld):
		return 0, fi, SkipHeld, false
	case errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND), errors.Is(err, windows.STATUS_OBJECT_PATH_NOT_FOUND):
		return 0, fi, "", true
	case errors.Is(err, windows.STATUS_FILE_IS_A_DIRECTORY):
		return 0, fi, SkipNotFile, false
	case err != nil:
		return 0, fi, SkipFailed, false
	}
	t, _ := windows.GetFileType(h)
	if t != windows.FILE_TYPE_DISK || windows.GetFileInformationByHandle(h, &fi) != nil {
		windows.CloseHandle(h)
		return 0, fi, SkipNotFile, false
	}
	switch {
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		windows.CloseHandle(h)
		return 0, fi, SkipLink, false
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		windows.CloseHandle(h)
		return 0, fi, SkipNotFile, false
	}
	return h, fi, "", false
}

func idOf(fi windows.ByHandleFileInformation) string {
	const hexd = "0123456789abcdef"
	b := make([]byte, 0, 24)
	for _, v := range []uint32{fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow} {
		for sh := 28; sh >= 0; sh -= 4 {
			b = append(b, hexd[(v>>uint(sh))&0xf])
		}
	}
	return string(b)
}

// Exists reports whether path is a plain file on a local drive, reached
// without a link (asking for its attributes only).
func Exists(path string) bool {
	h, _, _, _ := open(path)
	if h == 0 {
		return false
	}
	windows.CloseHandle(h)
	return true
}

// Look fingerprints path and checks its signature, safely (see the package
// comment).
func Look(path string, o Options) Facts {
	h, fi, skip, missing := open(path)
	if h == 0 {
		return Facts{Skip: skip, Missing: missing}
	}
	defer windows.CloseHandle(h)
	f := Facts{ID: idOf(fi), Size: int64(fi.FileSizeHigh)<<32 | int64(fi.FileSizeLow)}
	if o.Bait != nil {
		if b := o.Bait(f.ID); b != "" {
			f.Bait = b // never read
			return f
		}
	}
	if o.MaxHash > 0 && f.Size > o.MaxHash {
		f.Skip = SkipBig
		return f
	}
	// The same file again, for reading: no name involved, so it can't have
	// been swapped meanwhile.
	rh, err := ntOpen(h, "", windows.FILE_READ_DATA|windows.FILE_READ_ATTRIBUTES)
	switch {
	case errors.Is(err, errHeld):
		f.Skip = SkipHeld
		return f
	case err != nil:
		f.Skip = SkipFailed
		return f
	}
	defer windows.CloseHandle(rh)
	sum := sha256.New()
	buf := make([]byte, 1<<20)
	var total int64
	for {
		if !o.Deadline.IsZero() && time.Now().After(o.Deadline) {
			f.Skip = SkipSlow
			return f
		}
		var n uint32
		err := windows.ReadFile(rh, buf, &n, nil)
		if n > 0 {
			sum.Write(buf[:n])
			total += int64(n)
		}
		if err != nil && err != windows.ERROR_HANDLE_EOF {
			f.Skip = SkipFailed
			return f
		}
		if n == 0 || err == windows.ERROR_HANDLE_EOF {
			break
		}
		if o.MaxHash > 0 && total > o.MaxHash {
			f.Skip = SkipBig // grew meanwhile
			return f
		}
	}
	f.SHA256 = hex.EncodeToString(sum.Sum(nil))
	if _, err := windows.Seek(rh, 0, 0); err == nil {
		sig := provenance.VerifyHandle(path, rh)
		f.Signature = &sig
	}
	return f
}
