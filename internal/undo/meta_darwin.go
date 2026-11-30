package undo

import (
	"io/fs"
	"syscall"
	"time"
)

const (
	caseFolds = true // APFS as macOS sets it up
	oNoFollow = syscall.O_NOFOLLOW
)

// skipTop: folders at the top of the user folder that are apps' data.
var skipTop = []string{"Library"}

// MaxKeep: macOS deletes local snapshots after a day, whoever made them.
const MaxKeep = 24 * time.Hour

func times(fi fs.FileInfo) (change, birth time.Time) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return time.Unix(st.Ctimespec.Unix()), time.Unix(st.Birthtimespec.Unix())
	}
	return time.Time{}, time.Time{}
}
