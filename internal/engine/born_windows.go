package engine

import (
	"os"
	"syscall"
	"time"
)

// born is when a file was made: a copy gets its own creation time, even
// where it keeps its original's time of last write.
func born(fi os.FileInfo) time.Time {
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return time.Unix(0, d.CreationTime.Nanoseconds())
	}
	return time.Time{}
}
