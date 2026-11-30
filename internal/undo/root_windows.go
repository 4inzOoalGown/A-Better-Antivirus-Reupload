package undo

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// nameSurrogate is a reparse tag's "this leads to another name" bit
// (junctions, symbolic links), as in package baits' guard.
const nameSurrogate = 0x20000000

// ErrRootMoved: a folder a restore writes into isn't the one the preview
// looked at (swapped for a junction or link, or for another folder).
var ErrRootMoved = errors.New("isn't the folder the preview looked at (it was replaced, or is a junction or link now): nothing was restored there")

// checkRoot opens a restore's root without following a junction or link at
// it, and returns its identity. A folder of the person's outside their
// profile (moved: Documents on D:\) must belong to them (sid), as package
// baits' guard requires before it plants there.
func checkRoot(path, sid string, moved bool) (string, error) {
	u, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(u, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	defer windows.CloseHandle(h)
	var t struct{ Attributes, ReparseTag uint32 }
	if err := windows.GetFileInformationByHandleEx(h, windows.FileAttributeTagInfo, (*byte)(unsafe.Pointer(&t)), uint32(unsafe.Sizeof(t))); err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	if t.Attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && t.ReparseTag&nameSurrogate != 0 {
		return "", fmt.Errorf("%s is a junction or link: ABA doesn't restore through it", path)
	}
	if t.Attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return "", fmt.Errorf("%s isn't a folder", path)
	}
	if moved && !ownedBy(h, sid) {
		return "", fmt.Errorf("%s doesn't belong to you, so ABA restores nothing there", path)
	}
	return handleID(h)
}

func ownedBy(h windows.Handle, sid string) bool {
	want, err := windows.StringToSid(sid)
	if err != nil {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	o, _, err := sd.Owner()
	return err == nil && o != nil && o.Equals(want)
}

func handleID(h windows.Handle) (string, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return "", err
	}
	return fmt.Sprintf("%08x%08x%08x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow), nil
}

// openID is the identity of an open file or folder.
func openID(f *os.File) (string, error) { return handleID(windows.Handle(f.Fd())) }

// renameExcl renames old to new in the folder dir, never over anything
// there (no MOVEFILE_REPLACE_EXISTING): it fails with fs.ErrExist instead.
func renameExcl(dir *os.File, f *os.File, newName string) error {
	h, _, e := procReOpenFile.Call(f.Fd(), windows.DELETE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if windows.Handle(h) == windows.InvalidHandle {
		return e
	}
	defer windows.CloseHandle(windows.Handle(h))
	name, err := windows.UTF16FromString(newName)
	if err != nil {
		return err
	}
	name = name[:len(name)-1]
	// FILE_RENAME_INFORMATION: ReplaceIfExists (with padding), RootDirectory,
	// FileNameLength, FileName.
	buf := make([]byte, 20+2*len(name)+8)
	*(*uintptr)(unsafe.Pointer(&buf[8])) = dir.Fd()
	*(*uint32)(unsafe.Pointer(&buf[16])) = uint32(2 * len(name))
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[20])), len(name)), name)
	var iosb windows.IO_STATUS_BLOCK
	if st := windows.NtSetInformationFile(windows.Handle(h), &iosb, &buf[0], uint32(len(buf)), windows.FileRenameInformation); st != nil {
		if s, ok := st.(windows.NTStatus); ok {
			if s == windows.STATUS_OBJECT_NAME_COLLISION {
				return os.ErrExist
			}
			return s.Errno()
		}
		return st
	}
	return nil
}

// Attributes a restored file gets back from its copy.
const keepAttrs = windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED

// setAttrs gives f its copy's attributes (read-only, hidden...), through
// the handle.
func setAttrs(f *os.File, attrs uint32) error {
	attrs &= keepAttrs
	if attrs == 0 {
		return nil
	}
	h, _, e := procReOpenFile.Call(f.Fd(), windows.FILE_WRITE_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if windows.Handle(h) == windows.InvalidHandle {
		return e
	}
	defer windows.CloseHandle(windows.Handle(h))
	// FILE_BASIC_INFO: the four times (0: as they are), then the
	// attributes. A struct, not a byte array: Windows wants it 8-byte
	// aligned (else ERROR_NOACCESS).
	var b struct {
		Times [4]int64
		Attrs uint32
		_     uint32
	}
	b.Attrs = attrs
	return windows.SetFileInformationByHandle(windows.Handle(h), windows.FileBasicInfo, (*byte)(unsafe.Pointer(&b)), uint32(unsafe.Sizeof(b)))
}

// openDirIn opens the folder rel in r (os.Root never leaves r).
func openDirIn(r *os.Root, rel string) (*os.File, error) { return r.Open(rel) }

// diskFree is the room on the disk holding path.
func diskFree(path string) (free, total int64, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, 0, err
	}
	var avail, tot, fr uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &tot, &fr); err != nil {
		return 0, 0, err
	}
	return int64(avail), int64(tot), nil
}
