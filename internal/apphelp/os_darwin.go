package apphelp

import (
	"os/exec"
	"syscall"
)

// socketDir holds the socket: root's, in /var/run (gone at every boot).
const socketDir = "/var/run/file-access-monitor-app"

// outlive puts cmd in a session of its own: launchd ends the service's
// process group when it stops it, not this (as the updater does).
func outlive(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
