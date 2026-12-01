package engine

import (
	"fmt"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// born is when a file or folder was made: a copy gets its own creation
// time, even where it keeps its original's time of last write.
func born(fi os.FileInfo) time.Time {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return time.Time{}
}

// procStart is a process's create time as procinfo.CreateTime gives it (a
// FILETIME) as a time.
func procStart(ct int64) time.Time { return fileTime(ct) }

// fileFacts opens path once, for its attributes only (which neither waits on
// nor breaks an oplock, ABA's own on a bait included), without following a
// link or junction at its end, and reads everything from that one handle.
// Not ok for anything but a plain file.
func fileFacts(path string) (fileInfo, bool) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fileInfo{}, false
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fileInfo{}, false
	}
	defer windows.CloseHandle(h)
	var d windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &d) != nil || d.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fileInfo{}, false
	}
	return fileInfo{
		size:  int64(d.FileSizeHigh)<<32 | int64(d.FileSizeLow),
		mtime: time.Unix(0, d.LastWriteTime.Nanoseconds()),
		born:  time.Unix(0, d.CreationTime.Nanoseconds()),
		id:    fmt.Sprintf("%x:%x:%x", d.VolumeSerialNumber, d.FileIndexHigh, d.FileIndexLow),
	}, true
}
