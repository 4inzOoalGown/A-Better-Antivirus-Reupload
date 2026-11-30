package session

// The desktop app on macOS: opened by the service (root) on a catch for the
// person at the screen (the owner of /dev/console), in their login session
// (launchctl asuser) and as them (sudo -u), never with the service's
// rights. Its input (the app's ticket) goes in on a pipe.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// AppPeople is the person at the screen, if anyone is signed in there.
func AppPeople() ([]AppPerson, error) {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return nil, nil // the login window
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10))
	if err != nil {
		return nil, err
	}
	return []AppPerson{{UID: st.Uid, Name: u.Username, Home: u.HomeDir, Admin: isAdmin(u.Username)}}, nil
}

// isAdmin: a member of the admin group (the people macOS lets type an
// administrator's password), as Directory Services knows it.
func isAdmin(name string) bool {
	if name == "" || name[0] == '-' {
		return false
	}
	return exec.Command("/usr/sbin/dseditgroup", "-o", "checkmember", "-m", name, "admin").Run() == nil
}

// LaunchAppFor starts exe with args as p, in their login session, with
// input on its standard input.
func LaunchAppFor(p AppPerson, exe string, input []byte, args ...string) (*AppLaunch, error) {
	if !filepath.IsAbs(exe) {
		return nil, errors.New("app path must be absolute")
	}
	if os.Geteuid() != 0 {
		return nil, errors.New("only the service (root) launches into someone's session")
	}
	uid := strconv.FormatUint(uint64(p.UID), 10)
	cmd := exec.Command("/bin/launchctl", append([]string{"asuser", uid, "/usr/bin/sudo", "-u", "#" + uid, "-H", "--", exe}, args...)...)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return newLaunch(p.UID, cmd, nil), nil
}
