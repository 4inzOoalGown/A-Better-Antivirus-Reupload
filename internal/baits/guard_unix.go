//go:build !windows

package baits

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// ErrRedirect is what a link on the way to a bait gets (on Windows: see
// guard_windows.go; here the work is done with the person's own rights
// instead, see asOwner, so a link leads nowhere they couldn't go).
var ErrRedirect = errors.New("leads somewhere else (a link)")

// bfs does the file work for baits. Here it's the plain file calls: asOwner
// runs them with the rights of whoever controls the folder.
type bfs struct{ userID string }

func newFS(u config.UserInfo) *bfs { return &bfs{userID: u.SID} }

func (*bfs) mkdirAll(dir string) (string, error) {
	top := topMissingDir(dir)
	return top, os.MkdirAll(dir, 0o755)
}

func (*bfs) exists(p string) (bool, error) {
	_, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (*bfs) readOwn(p string, max int64) ([]byte, int64, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, &os.PathError{Op: "read", Path: p, Err: ErrRedirect}
	}
	if fi.Size() > max {
		return nil, fi.Size(), nil
	}
	file, err := os.Open(p)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()
	b, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(b)) > max {
		return nil, int64(len(b)), nil
	}
	return b, int64(len(b)), nil
}

func (*bfs) writeNew(p string, data []byte) error {
	file, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if e := file.Close(); err == nil {
		err = e
	}
	return err
}

func (*bfs) rewrite(p string, data []byte) error { return os.WriteFile(p, data, 0o644) }
func (*bfs) remove(p string) error               { return os.Remove(p) }
func (*bfs) removeDir(p string) bool             { return os.Remove(p) == nil }
func (*bfs) plainDir(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.IsDir()
}
func (*bfs) setTimes(p string, c, a, w time.Time) { setTimes(p, c, a, w) }
func (f *bfs) ownedBy(p string)                   { ownedBy(p, f.userID) }
func (f *bfs) ownedNew(p string)                  { ownedBy(p, f.userID) } // (see Windows' writeNew)
func (*bfs) indexedLikeFolder(p string)           { indexedLikeFolder(p) }
func (*bfs) setTripwire(p string) error           { return SetTripwire(p) }
func (*bfs) clearTripwire(p string) error         { return ClearTripwire(p) }

// CustomPath gives file p as ABA keeps it as a bait (here: as it is; the
// planting is done with your own rights, see asOwner).
func CustomPath(p string, u config.UserInfo) (string, error) { return filepath.Clean(p), nil }

// busy: a delete that failed with err may work in a moment.
func busy(err error) bool { return !errors.Is(err, ErrRedirect) }

// WriteNewFile makes file p with data, never over something that's there
// already (os.ErrExist), with the rights of whoever controls p's folder
// (asOwner): run as root (sudo) in a folder of the person's, a link they put
// on the way then leads nowhere they couldn't write themselves, and the file
// is theirs. (Windows: see guard_windows.go.)
func WriteNewFile(u config.UserInfo, p string, data []byte) error {
	var err error
	if e := asOwner(p, func() { err = newFS(u).writeNew(p, data) }); e != nil {
		return e
	}
	return err
}

// RemoveFile deletes file p, the same way.
func RemoveFile(u config.UserInfo, p string) error {
	var err error
	if e := asOwner(p, func() { err = os.Remove(p) }); e != nil {
		return e
	}
	return err
}

// Downloads is u's Downloads folder.
func Downloads(u config.UserInfo) string {
	if u.Downloads != "" {
		return u.Downloads
	}
	if u.Profile != "" {
		return filepath.Join(u.Profile, "Downloads")
	}
	return ""
}
