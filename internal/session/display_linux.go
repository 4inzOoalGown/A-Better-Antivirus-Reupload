package session

// Which screen the service may open the app's full view on (security review
// of PR #72): only one root can vouch for. The person's own programs can set
// DISPLAY and WAYLAND_DISPLAY in their systemd manager, and run a hidden
// compositor or X server of their own; a stealer that touched a bait could
// then have the full view opened where the person can't see it, and drive
// it. So the screen comes from logind:
//
//   - the session's controller (CONTROLLER= in /run/systemd/sessions/<id>,
//     written by logind; its process from the system bus): the compositor or
//     X server that took the session's screen and input devices;
//   - Wayland: the wayland-N socket in the person's run folder whose listener
//     is that controller (or its parent: KDE's kwin_wayland_wrapper listens
//     for kwin_wayland);
//   - X11: the X server's abstract socket (@/tmp/.X11-unix/XN, which can't be
//     taken from a running server) answered by the controller, or by root's
//     own X server for the display logind names (display managers that run
//     Xorg as root).
//
// The app is told which process its screen must be (ABA_DISPLAY_PID), checks
// its own connection against it before it uses a ticket, and hands GTK that
// very connection (cmd/aba-app/display_linux.go): nothing can be swapped in
// between. A screen that can't be vouched for gets the locked view and the
// popup, never a ticket.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// DisplayPIDEnv names the process the app's screen must be answered by.
const DisplayPIDEnv = "ABA_DISPLAY_PID"

// screen is a display vouched for: the variables the app needs, and the
// process that answers it.
type screen struct {
	env []string
	pid int
}

var sessionIDRe = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)

// sessionController is the bus name logind recorded as session id's
// controller ("" if none).
func sessionController(id string) string {
	if !sessionIDRe.MatchString(id) {
		return ""
	}
	b, err := os.ReadFile(filepath.Join("/run/systemd/sessions", id))
	if err != nil {
		return ""
	}
	return parseController(string(b))
}

var busNameRe = regexp.MustCompile(`^:[0-9]+\.[0-9]+$`)

func parseController(state string) string {
	sc := bufio.NewScanner(strings.NewReader(state))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "CONTROLLER="); ok && busNameRe.MatchString(v) {
			return v
		}
	}
	return ""
}

// busPID is the process behind a unique name on the system bus (the bus
// daemon says, not the process).
func busPID(name string) int {
	conn, err := dbus.SystemBusPrivate()
	if err != nil {
		return 0
	}
	defer conn.Close()
	if conn.Auth(nil) != nil || conn.Hello() != nil {
		return 0
	}
	var pid uint32
	if err := conn.BusObject().Call("org.freedesktop.DBus.GetConnectionUnixProcessID", 0, name).Store(&pid); err != nil {
		return 0
	}
	return int(pid)
}

// parentPID is pid's parent (0 if unknown).
func parentPID(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

// listener is who answers the Unix socket at addr ("@…" abstract): its pid
// and uid, as the kernel says (SO_PEERCRED of a connection to it).
func listener(addr string) (pid int, uid uint32, err error) {
	c, err := net.DialTimeout("unix", addr, 2*time.Second)
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *unix.Ucred
	var cerr error
	raw.Control(func(fd uintptr) { cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if cerr != nil {
		return 0, 0, cerr
	}
	return int(cred.Pid), cred.Uid, nil
}

// controllerOrParent: pid is the session's controller, or the process that
// started it (a wrapper that listens for it).
func controllerOrParent(pid, controller int) bool {
	return pid > 0 && controller > 0 && (pid == controller || pid == parentPID(controller))
}

var waylandRe = regexp.MustCompile(`^wayland-[0-9]{1,3}$`)
var x11Re = regexp.MustCompile(`^:([0-9]{1,3})(\.[0-9]+)?$`)

// trustedScreen is session s's screen, if root can vouch for it.
func trustedScreen(s loginSession, uid uint32, xauth string) (screen, error) {
	ctrl := 0
	if name := sessionController(s.ID); name != "" {
		ctrl = busPID(name)
	}
	switch s.Type {
	case "wayland":
		if ctrl == 0 {
			return screen{}, errors.New("the session has no controller")
		}
		rt := filepath.Join("/run/user", strconv.FormatUint(uint64(uid), 10))
		ents, err := os.ReadDir(rt)
		if err != nil {
			return screen{}, err
		}
		for _, e := range ents {
			if !waylandRe.MatchString(e.Name()) || !ownSocket(filepath.Join(rt, e.Name()), uid) {
				continue
			}
			pid, puid, err := listener(filepath.Join(rt, e.Name()))
			if err == nil && puid == uid && controllerOrParent(pid, ctrl) {
				return screen{env: []string{"WAYLAND_DISPLAY=" + e.Name(), "XDG_SESSION_TYPE=wayland", "GDK_BACKEND=wayland"}, pid: pid}, nil
			}
		}
		return screen{}, errors.New("no Wayland socket of the session's compositor")
	case "x11":
		var cands []int
		if m := x11Re.FindStringSubmatch(s.Display); m != nil {
			n, _ := strconv.Atoi(m[1])
			cands = append(cands, n)
		}
		for n := 0; n < 16; n++ {
			cands = append(cands, n)
		}
		for _, n := range cands {
			pid, puid, err := listener(fmt.Sprintf("@/tmp/.X11-unix/X%d", n))
			if err != nil {
				continue
			}
			named := s.Display != "" && x11Re.MatchString(s.Display) && strings.HasPrefix(s.Display+".", fmt.Sprintf(":%d.", n))
			if (puid == uid && controllerOrParent(pid, ctrl)) || (puid == 0 && named) {
				env := []string{fmt.Sprintf("DISPLAY=:%d", n), "XDG_SESSION_TYPE=x11", "GDK_BACKEND=x11"}
				if xauth != "" {
					env = append(env, "XAUTHORITY="+xauth) // only how to log in to it, not which one
				}
				return screen{env: env, pid: pid}, nil
			}
		}
		return screen{}, errors.New("no X server of the session")
	}
	return screen{}, fmt.Errorf("a %s session", s.Type)
}
