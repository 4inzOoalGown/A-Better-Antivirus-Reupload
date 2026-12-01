//go:build !windows

package engine

import (
	"fmt"
	"os"
	"syscall"
)

// fileFacts looks at path itself (never through a link at its end). Not ok
// for anything but a plain file.
func fileFacts(path string) (fileInfo, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return fileInfo{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileInfo{}, false
	}
	return fileInfo{size: fi.Size(), mtime: fi.ModTime(), born: born(fi), id: fmt.Sprintf("%x:%x", uint64(st.Dev), uint64(st.Ino))}, true
}
