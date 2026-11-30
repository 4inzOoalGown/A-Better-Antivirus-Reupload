package undo

import (
	"io/fs"
	"syscall"
	"time"
)

const (
	caseFolds = false
	oNoFollow = syscall.O_NOFOLLOW
)

var skipTop []string

const MaxKeep = 0

func times(fi fs.FileInfo) (change, birth time.Time) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctim.Unix()), time.Time{}
	}
	return time.Time{}, time.Time{}
}
