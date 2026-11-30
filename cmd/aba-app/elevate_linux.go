package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/apphelp"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// askTicket asks for an administrator's password (pkexec: the desktop's
// polkit dialog) and, with it, a ticket from the service (`aba app grant`
// run as root). The ticket comes back on pkexec's output, a pipe only this
// app holds.
func askTicket() (string, error) {
	pk := ""
	for _, p := range []string{"/usr/bin/pkexec", "/bin/pkexec"} {
		if _, err := os.Stat(p); err == nil {
			pk = p
			break
		}
	}
	if pk == "" {
		return "", errors.New("pkexec isn't installed: in a terminal, sudo aba shows everything")
	}
	// The grant program does only that (polkit's action with ABA's words is
	// for it alone); an install from before it has only aba itself.
	cmd := exec.Command(pk, paths.AppGrantProgram())
	if _, err := os.Stat(paths.AppGrantProgram()); err != nil {
		cmd = exec.Command(pk, paths.InstalledCLI(), "app", "grant", "--uid", strconv.Itoa(os.Getuid()))
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && (ee.ExitCode() == 126 || ee.ExitCode() == 127) {
			return "", errors.New("the password prompt was closed or refused")
		}
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(errb.String()))
	}
	t := strings.TrimSpace(out.String())
	if !apphelp.ValidTicket(t) {
		return "", errors.New("no ticket came back")
	}
	return t, nil
}

var lockFile *os.File

// otherCopyOpen reports whether this person has the app open already (it
// holds a lock in their run folder for as long as it runs).
func otherCopyOpen() bool {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir = filepath.Join("/run/user", strconv.Itoa(os.Getuid()))
	}
	return holdLock(filepath.Join(dir, "aba-app.lock"))
}

func holdLock(p string) bool {
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return true
	}
	lockFile = f // held until the app ends
	return false
}

// tellCantOpen: the window couldn't open; a desktop notification says why
// (the terminal has it too).
func tellCantOpen(err error) {
	if p, e := exec.LookPath("notify-send"); e == nil {
		exec.Command(p, "-a", "ABA", "ABA can't open", err.Error()).Run()
	}
}
