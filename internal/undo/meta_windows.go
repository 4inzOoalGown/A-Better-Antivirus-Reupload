package undo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const caseFolds = true

// skipTop: folders at the top of the user folder that are apps' data.
var skipTop = []string{"AppData"}

const MaxKeep = 0

// oNoFollow: Windows has none (os.Root keeps every open inside its folder;
// links and junctions at a root are refused by checkRoot).
const oNoFollow = 0

// listBuf is the buffer a folder is listed through.
var listBuf = 16 << 10

// File attributes that mean "never touch it".
const (
	attrSystem         = 0x4
	attrReparse        = 0x400
	attrOffline        = 0x1000
	attrRecallOnOpen   = 0x40000
	attrRecallOnAccess = 0x400000
)

func skipWhy(attrs uint32) string {
	switch {
	case attrs&(attrOffline|attrRecallOnOpen|attrRecallOnAccess) != 0:
		return "only in the cloud (OneDrive keeps its own versions)"
	case attrs&attrReparse != 0:
		return "a link, junction or cloud file"
	case attrs&attrSystem != 0:
		return "a system file"
	}
	return ""
}

// listDir lists a folder without opening anything in it. Windows' own
// listing, which also gives each file's change time (FILE_ID_BOTH_DIR_INFO),
// unlike the one Go's os.ReadDir uses.
func listDir(dir string) ([]Meta, error) {
	p, err := windows.UTF16PtrFromString(longPath(dir))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: dir, Err: err}
	}
	defer windows.CloseHandle(h)
	serial := uint32(0)
	var dinfo windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &dinfo) == nil {
		serial = dinfo.VolumeSerialNumber
	}
	var out []Meta
	// 8-byte aligned, as the call wants.
	words := make([]uint64, listBuf/8)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), listBuf)
	class := uint32(windows.FileIdBothDirectoryRestartInfo)
	for {
		err := windows.GetFileInformationByHandleEx(h, class, &buf[0], uint32(len(buf)))
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			break
		}
		if err != nil {
			return out, &fs.PathError{Op: "list", Path: dir, Err: err}
		}
		class = windows.FileIdBothDirectoryInfo
		off := 0
		for {
			e := buf[off:]
			if len(e) < 104 {
				break
			}
			next := binary.LittleEndian.Uint32(e[0:])
			nameLen := int(binary.LittleEndian.Uint32(e[60:]))
			if 104+nameLen > len(e) {
				break
			}
			u := make([]uint16, nameLen/2)
			for i := range u {
				u[i] = binary.LittleEndian.Uint16(e[104+2*i:])
			}
			name := string(utf16.Decode(u))
			if name != "." && name != ".." {
				attrs := binary.LittleEndian.Uint32(e[56:])
				m := Meta{
					Name:   name,
					Birth:  filetime(e[8:]),
					Mod:    filetime(e[24:]),
					Change: filetime(e[32:]),
					Size:   int64(binary.LittleEndian.Uint64(e[40:])),
					Dir:    attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
					Skip:   skipWhy(attrs),
					Attrs:  attrs,
				}
				if fid := binary.LittleEndian.Uint64(e[96:]); fid != 0 && serial != 0 {
					m.ID = fmt.Sprintf("%08x%08x%08x", serial, uint32(fid>>32), uint32(fid))
				}
				m.Regular = !m.Dir && attrs&attrReparse == 0
				out = append(out, m)
			}
			if next == 0 {
				break
			}
			off += int(next)
		}
	}
	return out, nil
}

func filetime(b []byte) time.Time {
	ft := int64(binary.LittleEndian.Uint64(b))
	if ft == 0 {
		return time.Time{}
	}
	return time.Unix(0, (ft-116444736000000000)*100)
}

func metaOf(fi fs.FileInfo) Meta {
	m := Meta{Name: fi.Name(), Dir: fi.IsDir(), Regular: fi.Mode().IsRegular(), Size: fi.Size(), Mod: fi.ModTime()}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		m.Skip = skipWhy(d.FileAttributes)
		m.Attrs = d.FileAttributes
		m.Birth = time.Unix(0, d.CreationTime.Nanoseconds())
		if d.FileAttributes&attrReparse != 0 {
			m.Regular = false
		}
	}
	return m
}

// openRead opens a file to read it, never through a link or junction at its
// end, with backup rights (an administrator reads what's in a copy as it is).
func openRead(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(longPath(path))
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err == nil && info.FileAttributes&(attrReparse|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return nil, &fs.PathError{Op: "open", Path: path, Err: errors.New("not a plain file")}
	}
	return os.NewFile(uintptr(h), path), nil
}

// longPath lets paths past 260 characters through (and leaves device paths
// such as a shadow copy's alone).
func longPath(p string) string {
	if len(p) >= 2 && p[0] == '\\' && p[1] == '\\' {
		return p
	}
	return `\\?\` + p
}
