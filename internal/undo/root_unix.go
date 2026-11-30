//go:build !windows

package undo

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// ErrRootMoved: a folder a restore writes into isn't the one the preview
// looked at (swapped for a link, or for another folder).
var ErrRootMoved = errors.New("isn't the folder the preview looked at (it was replaced, or is a link now): nothing was restored there")

// checkRoot looks at a restore's root without following a link at it: a
// real folder, the person's own (uid), and returns its identity.
func checkRoot(path, uid string, moved bool) (string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is a link: ABA doesn't restore through it", path)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("%s isn't a folder", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("%s: no owner", path)
	}
	if uid == "" && testing.Testing() {
		// (tests: their own folders, whoever runs them)
	} else if want, err := strconv.ParseUint(uid, 10, 32); err != nil || uint64(st.Uid) != want {
		return "", fmt.Errorf("%s doesn't belong to you, so ABA restores nothing there", path)
	}
	return fmt.Sprintf("%x:%x", uint64(st.Dev), uint64(st.Ino)), nil
}

// openID is the identity of an open file or folder.
func openID(f *os.File) (string, error) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x:%x", uint64(st.Dev), uint64(st.Ino)), nil
}

// setAttrs: Windows' attributes; nothing here (sameAs did the mode).
func setAttrs(*os.File, uint32) error { return nil }

// openDirIn opens the folder rel in r, refusing a link there.
func openDirIn(r *os.Root, rel string) (*os.File, error) {
	return r.OpenFile(rel, os.O_RDONLY|syscall.O_DIRECTORY|oNoFollow, 0)
}

// diskFree is the room on the disk holding path.
func diskFree(path string) (free, total int64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), int64(st.Blocks) * int64(st.Bsize), nil
}
