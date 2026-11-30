// Package watchdog is the "ABA isn't running" warning: a small check that
// doesn't depend on ABA's own programs, so it still speaks up when the
// service is stopped, removed, or its program was taken away (another
// antivirus quarantining it, say). A dead service sends no alert; this does,
// on the computer.
//
// It's the operating system's own scheduler running the operating system's
// own tools, as the person signed in (no privileges), at sign-in and every
// hour: Windows' Task Scheduler with its script host, a launchd agent with
// the shell on macOS, a systemd user timer with the shell on Linux. It only
// reads the service's state and shows a message. What it runs is kept where
// only administrators can change it (the task, the agent's and the timer's
// files, the script next to ABA's programs), so nobody can turn it into
// something else; anything that can remove it could remove ABA as well.
//
// No phone alert yet (the owner's choice, 2026-11-29: later).
package watchdog

import "github.com/vulnix0x4/a-better-antivirus/internal/platform"

// Name is what the check is called where the system lists it, next to the
// service's own name.
const Name = "File Access Monitor check"

// Message is the warning's first line.
const Message = "A Better Antivirus isn't protecting this " + platform.PC + "."

// recheck is how long the check waits before saying so: an update or a
// restart stops the service for a moment.
const recheck = 90

// Install puts the check in place (again), and reports what it did.
func Install() (string, error) { return install() }

// Remove takes it away (uninstall).
func Remove() error { return remove() }

// Status says whether the check is in place, and if not, what's missing.
func Status() (ok bool, detail string) { return status() }

// Ensure puts the check in place if it isn't, or isn't as this version
// makes it (the service calls it at start: installs from before it existed
// get it with their first update).
func Ensure() (changed bool, err error) {
	if ok, _ := status(); ok && current() {
		return false, nil
	}
	_, err = install()
	return err == nil, err
}
