package engine

import (
	"os"
	"syscall"
	"time"
)

// born is as near as Linux tells when a file was made: its last change of
// status, which for a fresh copy is when it was made.
func born(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctim.Sec, st.Ctim.Nsec)
	}
	return time.Time{}
}
