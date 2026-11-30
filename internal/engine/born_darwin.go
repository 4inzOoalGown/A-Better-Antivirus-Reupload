package engine

import (
	"os"
	"syscall"
	"time"
)

// born is when a file was made (its birth time).
func born(fi os.FileInfo) time.Time {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Birthtimespec.Sec, st.Birthtimespec.Nsec)
	}
	return time.Time{}
}
