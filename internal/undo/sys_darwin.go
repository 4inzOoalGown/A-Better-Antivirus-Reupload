package undo

// macOS: APFS local snapshots of the data volume, made with tmutil (Time
// Machine's local snapshots: Apple keeps APFS snapshots of a program's own
// behind a restricted entitlement). ABA records the dates it made and only
// ever deletes those. macOS deletes local snapshots after a day, and sooner
// when space runs low, whoever made them. A snapshot is read by mounting it
// read-only in a private folder of ABA's.

import (
	"strconv"

	"bufio"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

const (
	tmutil     = "/usr/bin/tmutil"
	mountAPFS  = "/sbin/mount_apfs"
	umountCmd  = "/sbin/umount"
	dataVolume = "/System/Volumes/Data"
	dateLayout = "2006-01-02-150405"
)

var snapDate = regexp.MustCompile(`(?:com\.apple\.TimeMachine\.)?(\d{4}-\d{2}-\d{2}-\d{6})(?:\.local)?`)

type sysDarwin struct{}

// Sys is this system's copies.
func Sys() System { return sysDarwin{} }

func run(timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return string(out), fmt.Errorf("%s %s: %s", filepath.Base(name), strings.Join(args, " "), msg)
	}
	return string(out), nil
}

func (sysDarwin) Supported() error {
	if _, err := os.Stat(tmutil); err != nil {
		return ErrUnsupported
	}
	if fi, err := os.Stat(dataVolume); err != nil || !fi.IsDir() {
		return errors.New("ransomware undo needs macOS 10.15 or later")
	}
	return nil
}

func dev(p string) (int32, bool) {
	var st syscall.Stat_t
	if syscall.Stat(p, &st) != nil {
		return 0, false
	}
	return st.Dev, true
}

func (sysDarwin) VolumeOf(path string) (string, error) {
	d, ok := dev(path)
	dd, ok2 := dev(dataVolume)
	if !ok || !ok2 {
		return "", fmt.Errorf("can't tell which disk %s is on", path)
	}
	if d != dd {
		return "", fmt.Errorf("%s isn't on this Mac's own disk", path)
	}
	return "/", nil
}

func parseDate(s string) (string, time.Time, bool) {
	m := snapDate.FindStringSubmatch(s)
	if m == nil {
		return "", time.Time{}, false
	}
	t, err := time.ParseInLocation(dateLayout, m[1], time.Local)
	return m[1], t, err == nil
}

func (sysDarwin) Create(volume string) (Copy, error) {
	out, err := run(2*time.Minute, tmutil, "localsnapshot")
	if err != nil {
		return Copy{}, err
	}
	// "Created local snapshot with date: 2026-11-30-140501"
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "date") {
			if id, t, ok := parseDate(l); ok {
				return Copy{ID: id, Volume: "/", Created: t, Ours: true, Kind: "ABA"}, nil
			}
		}
	}
	return Copy{}, fmt.Errorf("tmutil didn't say which snapshot it made: %q", strings.TrimSpace(out))
}

func (sysDarwin) List(volume string) ([]Copy, error) {
	out, err := run(time.Minute, tmutil, "listlocalsnapshots", "/")
	if err != nil {
		return nil, err
	}
	var cs []Copy
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(l, "com.apple.TimeMachine.") {
			continue
		}
		if id, t, ok := parseDate(l); ok {
			cs = append(cs, Copy{ID: id, Volume: "/", Created: t, Kind: "Time Machine"})
		}
	}
	return cs, nil
}

func validID(id string) bool {
	_, _, ok := parseDate(id)
	return ok && len(id) == len(dateLayout)
}

func (sysDarwin) Delete(c Copy) error {
	if !validID(c.ID) {
		return fmt.Errorf("not a snapshot's date: %q", c.ID)
	}
	_, err := run(2*time.Minute, tmutil, "deletelocalsnapshots", c.ID)
	return err
}

func (s sysDarwin) Gone(c Copy) bool {
	cs, err := s.List(c.Volume)
	if err != nil {
		return false
	}
	for _, x := range cs {
		if x.ID == c.ID {
			return false
		}
	}
	return true
}

type macReader struct{ dir string }

func (sysDarwin) Open(c Copy) (Reader, error) {
	if !validID(c.ID) {
		return nil, fmt.Errorf("not a snapshot's date: %q", c.ID)
	}
	// A folder of this process's own (two looks at once never unmount each
	// other's); those of processes that are gone are unmounted first.
	base := filepath.Join(paths.DataDir(), "undo-mount")
	if es, err := os.ReadDir(base); err == nil {
		for _, e := range es {
			_, pid, ok := strings.Cut(e.Name(), "@")
			n, err := strconv.Atoi(pid)
			if !ok || err != nil || n == os.Getpid() || unix.Kill(n, 0) == nil {
				continue
			}
			d := filepath.Join(base, e.Name())
			run(time.Minute, umountCmd, d)
			os.Remove(d)
		}
	}
	dir := filepath.Join(base, c.ID+"@"+strconv.Itoa(os.Getpid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if _, err := run(2*time.Minute, mountAPFS, "-o", "rdonly,nobrowse", "-s", "com.apple.TimeMachine."+c.ID+".local", dataVolume, dir); err != nil {
		os.Remove(dir)
		if strings.Contains(err.Error(), "ermission") || strings.Contains(err.Error(), "not permitted") {
			return nil, fmt.Errorf("macOS didn't let ABA open the snapshot (%v): run this from the ABA app, or give Terminal Full Disk Access", err)
		}
		return nil, err
	}
	return &macReader{dir: dir}, nil
}

func (r *macReader) Path(live string) string {
	live = filepath.Clean(live)
	rel := strings.TrimPrefix(live, dataVolume)
	if !strings.HasPrefix(rel, "/") {
		return ""
	}
	return filepath.Join(r.dir, rel)
}

func (r *macReader) Close() error {
	_, err := run(time.Minute, umountCmd, r.dir)
	if err != nil {
		_, err = run(time.Minute, umountCmd, "-f", r.dir)
	}
	if err == nil {
		os.Remove(r.dir)
		os.Remove(filepath.Dir(r.dir)) // (only if empty)
	}
	return err
}

func (sysDarwin) Space(volume string) (Space, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dataVolume, &st); err != nil {
		return Space{}, err
	}
	return Space{Total: int64(st.Blocks) * int64(st.Bsize), Free: int64(st.Bavail) * int64(st.Bsize)}, nil
}

func (sysDarwin) Resize(string, int64) error { return nil }

// ServiceProblem: nothing the system needs is switched off ("").
func ServiceProblem() string { return "" }

// DiskName is how people know a disk.
func DiskName(string) string { return "this Mac's disk" }

// Evicted: macOS drops local snapshots by itself (after a day, or when
// space runs low) and says nothing; the Mac never alarms on it.
func (sysDarwin) Evicted(time.Time) bool { return true }
