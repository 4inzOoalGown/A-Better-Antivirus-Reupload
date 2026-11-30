package safefile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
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
	case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_CDROM: // (a mounted ISO is a CD drive)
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

// ntOpen opens name relative to dir (an empty name: dir itself again; a
// name starting with ":" a stream of it), following no link on the way,
// never waiting on an oplock.
func ntOpen(dir windows.Handle, name string, access uint32) (windows.Handle, error) {
	return ntOpenOpts(dir, name, access, windows.FILE_NON_DIRECTORY_FILE)
}

func ntOpenOpts(dir windows.Handle, name string, access, opts uint32) (windows.Handle, error) {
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
		opts|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_COMPLETE_IF_OPLOCKED|windows.FILE_OPEN_REPARSE_POINT,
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

// zoneOf reads the download mark (the Zone.Identifier stream) of the file
// open as h, through h: never by name, never waiting on an oplock on the
// stream, at most 8 KB.
func zoneOf(h windows.Handle) []byte {
	zh, err := ntOpen(h, ":Zone.Identifier", windows.FILE_READ_DATA)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(zh)
	buf := make([]byte, 8<<10)
	var n uint32
	if windows.ReadFile(zh, buf, &n, nil) != nil && n == 0 {
		return nil
	}
	return buf[:n]
}

// open opens path for its attributes: the first step of a look.
func open(path string) (h windows.Handle, fi windows.ByHandleFileInformation, skip string, missing bool) {
	root, rest, ok := split(path)
	if !ok {
		return 0, fi, NotLocalWord(path), false
	}
	r, err := rootOf(root)
	if err != nil {
		return 0, fi, SkipNoDrive, false
	}
	defer windows.CloseHandle(r)
	h, err = ntOpen(r, rest, windows.FILE_READ_ATTRIBUTES)
	switch {
	case errors.Is(err, windows.STATUS_REPARSE_POINT_ENCOUNTERED):
		return 0, fi, linkWord(r, rest), false
	case errors.Is(err, windows.STATUS_INVALID_PARAMETER):
		// A Windows from before OBJ_DONT_REPARSE: no safe way to look.
		return 0, fi, SkipOldWin, false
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
	case fi.FileAttributes&cloudAttrs != 0 || (fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && cloudTag(tagOf(h))):
		windows.CloseHandle(h)
		return 0, fi, SkipCloud, false
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		windows.CloseHandle(h)
		return 0, fi, SkipLink, false
	case fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0:
		windows.CloseHandle(h)
		return 0, fi, SkipNotFile, false
	}
	return h, fi, "", false
}

// linkWord says what stopped an open at a reparse point on the way to
// rest: a cloud folder (OneDrive) or a link. Each part of the path is
// opened in turn, itself not followed, until the one that's a reparse
// point; its tag tells.
func linkWord(root windows.Handle, rest string) string {
	parts := strings.Split(rest, `\`)
	for i := 1; i <= len(parts); i++ {
		h, err := ntOpenOpts(root, strings.Join(parts[:i], `\`), windows.FILE_READ_ATTRIBUTES, 0)
		if err != nil {
			return SkipLink
		}
		tag := tagOf(h)
		windows.CloseHandle(h)
		switch {
		case tag == 0:
			continue
		case cloudTag(tag):
			return SkipCloud
		default:
			return SkipLink
		}
	}
	return SkipLink
}

// tagOf is the reparse tag of the file open as h (0: none).
func tagOf(h windows.Handle) uint32 {
	var info struct{ Attributes, Tag uint32 }
	if windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))) != nil {
		return 0
	}
	if info.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return 0
	}
	return info.Tag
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

// Probe reports whether path is a plain file on a local drive (asking for
// its attributes only). skip says why ABA couldn't tell (a link in the
// way, a cloud file, another program holding it): a search for a file
// should stop there rather than try the next folder.
func Probe(path string) (found bool, skip string) {
	h, _, skip, _ := open(path)
	if h == 0 {
		if skip == SkipRemote || skip == SkipNoDrive || skip == SkipNotFile {
			skip = "" // simply not a file here
		}
		return false, skip
	}
	windows.CloseHandle(h)
	return true, ""
}

// ID is the file ID (paths.FileID's form) of the plain file at path,
// reached without following any link ("" with ok false otherwise).
func ID(path string) (string, bool) {
	h, fi, _, _ := open(path)
	if h == 0 {
		return "", false
	}
	windows.CloseHandle(h)
	return idOf(fi), true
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
	f.Zone = zoneOf(h)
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
	script := scriptType(path)
	var kept []byte // a script's bytes, for checking its signature from a copy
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
			if script && total <= maxScript {
				kept = append(kept, buf[:n]...)
			}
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
	switch {
	case script:
		// Its checker would open it again by name (which could lead
		// anywhere by now): check ABA's own copy of the bytes just read.
		if total <= maxScript && o.ScratchDir != "" {
			if sig, ok := verifyCopy(o.ScratchDir, filepath.Ext(path), kept); ok {
				f.Signature = &sig
			}
		}
	default:
		if _, err := windows.Seek(rh, 0, 0); err == nil {
			sig := provenance.VerifyHandle(path, rh)
			f.Signature = &sig
		}
	}
	return f
}

// verifyCopy writes data to a new file in dir (ABA's own, which only it
// can write to) with the extension ext, checks its signature there, and
// deletes it.
func verifyCopy(dir, ext string, data []byte) (provenance.Result, bool) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return provenance.Result{}, false
	}
	tf, err := os.CreateTemp(dir, "verify-*"+strings.ToLower(ext))
	if err != nil {
		return provenance.Result{}, false
	}
	name := tf.Name()
	defer os.Remove(name)
	_, werr := tf.Write(data)
	if cerr := tf.Close(); werr != nil || cerr != nil {
		return provenance.Result{}, false
	}
	return provenance.VerifyUncached(name), true
}
