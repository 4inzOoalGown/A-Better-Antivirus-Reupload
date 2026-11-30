package apphelp

import (
	"os/exec"
	"syscall"
)

// outlive puts cmd in a session of its own: launchd ends the service's
// process group when it stops it, not this (as the updater does).
func outlive(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
