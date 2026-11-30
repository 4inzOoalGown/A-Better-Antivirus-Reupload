package paths

// Where ABA lives on macOS. Like on Windows and Linux it goes by a neutral
// name ("File Access Monitor"), in the folder macOS keeps such things in.
//
// The program is an app bundle that never shows a window. It's a bundle so
// that it gets a name and a place in System Settings' Full Disk Access list,
// which ABA needs (see svcctl_darwin.go): the service runs Apple's eslogger,
// and macOS only lets a program with Full Disk Access do that.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	// One program file: the app bundle's main program, which the service runs
	// and which /usr/local/bin/aba links to. (A second copy inside a signed
	// bundle would be a second piece of signed code, and copying one over the
	// other would break the signature.)
	CLIExe     = "famsvc"
	ServiceExe = "famsvc"
	AppExe     = "aba-app" // the desktop app's program, inside AppBundlePath (docs/app-unix.md)

	// AppOffName, in the support folder, says the app was left out on
	// purpose (ABA_NO_APP=1 at install): updates don't bring it back. (Not
	// in the program's bundle: that would break its signature.)
	AppOffName = "aba-app.off"

	// AppBundleID names the desktop app to macOS.
	AppBundleID = "com.fileaccessmonitor.aba"

	// CommandName is what people type.
	CommandName = "aba"

	// The Mac's file systems ignore case unless a volume was formatted
	// otherwise.
	foldCase = true

	// BundleID names the program to macOS (Full Disk Access, launchd).
	BundleID = "com.fileaccessmonitor.service"
)

// SupportDir holds everything of ABA's: the app and its data. Only root can
// write there.
func SupportDir() string { return "/Library/Application Support/" + ServiceDisplayName }

// AppBundle is the program as macOS sees it.
func AppBundle() string { return filepath.Join(SupportDir(), ServiceDisplayName+".app") }

// AppBundlePath is the desktop app, where people look for apps. The bundle
// and everything in it are root's.
func AppBundlePath() string { return "/Applications/ABA.app" }

func installedApp() string { return filepath.Join(AppBundlePath(), "Contents", "MacOS", AppExe) }

// AppSocketDir holds the service's socket for the desktop app (root's;
// docs/app-unix.md).
func AppSocketDir() string { return "/var/run/file-access-monitor-app" }

// AppOffFile marks an install that was asked to leave the app out.
func AppOffFile() string { return filepath.Join(SupportDir(), AppOffName) }

// InstallDir holds the program files, inside the bundle.
func InstallDir() string { return filepath.Join(AppBundle(), "Contents", "MacOS") }

// DataDir holds config, state, alerts and the log. Only root can read them:
// they list every bait and every program you trusted. What `aba` shows
// without root comes from PublicStatusFile.
func DataDir() string { return filepath.Join(SupportDir(), "Data") }

// Long has nothing to expand: there are no 8.3 short names here.
func Long(p string) string { return p }

// FileID identifies the file at p whatever name it's reached by (two hard
// links to one file have the same ID): its device and inode. It doesn't open
// the file and doesn't follow a symbolic link at p.
func FileID(p string) (string, bool) {
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return "", false
	}
	return fmt.Sprintf("%x:%x", uint64(st.Dev), st.Ino), true
}

// OpenRegular opens the ordinary file at p for reading, and nothing else:
// not a device, a pipe or a socket, wherever links on the way lead. ABA runs
// as root, and a name in your folders can be made to lead to a device or a
// pipe that never answers. The links are followed here, without opening
// anything; then the place they lead to is opened refusing any link on the
// way (so it can't be swapped meanwhile), without waiting, and checked.
// Only devfs (/dev) holds devices: nothing there is opened.
func OpenRegular(p string) (*os.File, error) {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return nil, err
	}
	if real == "/dev" || strings.HasPrefix(real, "/dev/") {
		return nil, &os.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	fd, err := unix.Open(real, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW_ANY, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: p, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: p, Err: errNotRegular}
	}
	return os.NewFile(uintptr(fd), p), nil
}
