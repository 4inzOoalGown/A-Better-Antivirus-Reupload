package apphelp

import (
	"os"
	"os/exec"
	"syscall"
)

// socketDir holds the socket: root's, in /run (gone at every boot).
const socketDir = "/run/file-access-monitor-app"

// outlive makes cmd a unit of its own (systemd-run, like the updater), so it
// keeps running when the service stops (an update, an uninstall); --pipe
// gives it this process's output pipe, which the app holds the other end of.
func outlive(cmd *exec.Cmd) {
	for _, run := range []string{"/usr/bin/systemd-run", "/bin/systemd-run"} {
		if _, err := os.Stat(run); err == nil {
			cmd.Args = append([]string{run, "--quiet", "--collect", "--pipe", "--"}, cmd.Args...)
			cmd.Path = run
			return
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
