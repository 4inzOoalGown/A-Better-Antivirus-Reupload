package undo

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// renameExcl renames f (in dir) to newName in dir, never over anything
// there (RENAME_NOREPLACE): fs.ErrExist instead.
func renameExcl(dir *os.File, f *os.File, newName string) error {
	err := unix.Renameat2(int(dir.Fd()), filepath.Base(f.Name()), int(dir.Fd()), newName, unix.RENAME_NOREPLACE)
	if errors.Is(err, unix.EEXIST) {
		return os.ErrExist
	}
	return err
}
