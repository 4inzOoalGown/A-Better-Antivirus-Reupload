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

// askTicket asks macOS for an administrator's password and, with it, a
// ticket from the service (`aba app grant` run as root). The script takes
// its words as arguments, never pasted into it; the ticket comes back on
// osascript's output, a pipe only this app holds.
func askTicket() (string, error) {
	cmd := exec.Command("/usr/bin/osascript",
		"-e", "on run argv",
		"-e", `do shell script (quoted form of (item 1 of argv)) & " app grant --uid " & (item 2 of argv) with prompt "ABA needs an administrator's password to open." with administrator privileges`,
		"-e", "end run",
		paths.InstalledCLI(), strconv.Itoa(os.Getuid()))
	// Nothing of how this app was started (sudo, when the service started
	// it) goes along: the uid it says is its own.
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SUDO_") && !strings.HasPrefix(kv, "PKEXEC_") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if strings.Contains(errb.String(), "-128") {
			return "", errors.New("the password prompt was cancelled")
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
// holds a lock in their own temporary folder for as long as it runs: the
// one macOS keeps for them, not $TMPDIR, which the service doesn't pass).
func otherCopyOpen() bool {
	f, err := os.OpenFile(filepath.Join(tempDir(), "aba-app.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return true
	}
	lockFile = f
	return false
}

// tellCantOpen: the window couldn't open; a dialog says why.
func tellCantOpen(err error) {
	exec.Command("/usr/bin/osascript", "-e", "on run argv", "-e", `display dialog (item 1 of argv) with title "ABA" buttons {"OK"} default button "OK" with icon stop`, "-e", "end run",
		"ABA can't open: "+err.Error()).Run()
}
