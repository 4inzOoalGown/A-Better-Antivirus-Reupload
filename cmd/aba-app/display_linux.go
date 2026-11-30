package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// displayPIDEnv: the process the service vouched for as this person's
// screen (internal/session, display_linux.go).
const displayPIDEnv = "ABA_DISPLAY_PID"

var x11DisplayRe = regexp.MustCompile(`^:([0-9]{1,3})(\.[0-9]+)?$`)

// pinDisplay makes sure the screen this app opens on is the one the
// service vouched for, before it uses the service's ticket: it connects to
// it, asks the kernel who answers (SO_PEERCRED), and on Wayland hands GTK
// that very connection (WAYLAND_SOCKET), so nothing can be put in its place
// meanwhile. (An X server's abstract socket can't be taken from a running
// server.)
func pinDisplay() error {
	want, err := strconv.Atoi(os.Getenv(displayPIDEnv))
	os.Unsetenv(displayPIDEnv)
	if err != nil || want <= 0 {
		return errors.New("the service named no screen")
	}
	if wd := os.Getenv("WAYLAND_DISPLAY"); wd != "" {
		if strings.ContainsRune(wd, '/') {
			return fmt.Errorf("odd WAYLAND_DISPLAY %q", wd)
		}
		rt := os.Getenv("XDG_RUNTIME_DIR")
		if !filepath.IsAbs(rt) {
			return errors.New("no run folder")
		}
		fd, err := connectUnix(filepath.Join(rt, wd))
		if err != nil {
			return err
		}
		if pid, err := peerPID(fd); err != nil || pid != want {
			unix.Close(fd)
			return fmt.Errorf("the Wayland socket is answered by pid %d, not %d", pid, want)
		}
		os.Setenv("WAYLAND_SOCKET", strconv.Itoa(fd))
		os.Setenv("GDK_BACKEND", "wayland")
		return nil
	}
	m := x11DisplayRe.FindStringSubmatch(os.Getenv("DISPLAY"))
	if m == nil {
		return errors.New("no screen to open on")
	}
	fd, err := connectUnix("@/tmp/.X11-unix/X" + m[1])
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if pid, err := peerPID(fd); err != nil || pid != want {
		return fmt.Errorf("the X server is pid %d, not %d", pid, want)
	}
	os.Setenv("GDK_BACKEND", "x11")
	return nil
}

func connectUnix(path string) (int, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	sa := &unix.SockaddrUnix{Name: path} // "@…": the abstract namespace
	if err := unix.Connect(fd, sa); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func peerPID(fd int) (int, error) {
	c, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return int(c.Pid), nil
}
