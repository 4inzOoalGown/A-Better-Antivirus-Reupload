package install

// What installing takes on Linux beyond the shared plan: finding out who is
// being protected (the person who ran sudo, not root), checking that this
// kernel can watch files, and the `aba` link on the PATH.

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/people"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// CurrentUser is the person being protected: the person at this computer,
// not root (whom the installer runs as) or an administrator whose password
// was typed for them (see package people).
func CurrentUser() (config.UserInfo, error) { return people.Current() }

// cleanupSteps: no earlier generations of ABA on Linux to clear away.
func cleanupSteps() []Step { return nil }

// detectionSteps check what Linux needs to notice a bait being opened and to
// keep a program frozen. Nothing has to be switched on, so there is nothing
// to remember for uninstall; this only says early, and plainly, when a
// kernel can't do it.
func detectionSteps() []Step {
	return []Step{{Name: "Checking that this kernel can watch files", Run: func() (string, error) {
		w, err := fanwatch.New()
		if err != nil {
			return "", fmt.Errorf("ABA can't watch files here: %w", err)
		}
		held := w.Held()
		w.Close()
		go w.Run() // lets go of it
		detail := "fanotify: the kernel stops whoever opens a bait until ABA has looked"
		if !held {
			detail = "fanotify without permission events: readers are frozen a moment after they open a bait, not before"
		}
		if err := procinfo.FreezerStatus(); err != nil {
			detail += "; no cgroup v2 freezer, so a frozen program is only stopped"
		}
		return detail, nil
	}}}
}

// restoreSteps undo what's left in the system on uninstall: the frozen
// control group (whatever is still in it was released a step earlier) and
// ABA's folder under /run.
func restoreSteps() []Step {
	return []Step{{Name: "Removing the frozen group", Soft: true, Run: func() (string, error) {
		err := procinfo.RemoveFreezer()
		os.RemoveAll(paths.RunDir())
		return "", err
	}}}
}

// The command people type is a link in /usr/local/bin, which is on
// everyone's PATH, to the installed program.
const pathLink = "/usr/local/bin/" + paths.CLIExe

func ours(dir string) bool {
	target, err := os.Readlink(pathLink)
	return err == nil && target == filepath.Join(dir, paths.CLIExe)
}

// AddToPath makes `aba` in dir something people can type in a terminal.
func AddToPath(dir string) error {
	if ours(dir) {
		return nil
	}
	if _, err := os.Lstat(pathLink); err == nil {
		return fmt.Errorf("%s already exists and isn't ABA's: run %s directly, or remove it", pathLink, filepath.Join(dir, paths.CLIExe))
	}
	if err := os.MkdirAll(filepath.Dir(pathLink), 0o755); err != nil {
		return err
	}
	return os.Symlink(filepath.Join(dir, paths.CLIExe), pathLink)
}

// RemoveFromPath undoes AddToPath.
func RemoveFromPath(dir string) error {
	if !ours(dir) {
		return nil
	}
	return os.Remove(pathLink)
}

// deleteProgramFiles removes the install folder on uninstall. A running
// program can be deleted on Linux, the one doing the uninstalling included.
func deleteProgramFiles() (string, error) {
	return "", os.RemoveAll(paths.InstallDir())
}

// scheduleDelete deletes p (see deleteProgramFiles: now always works).
func scheduleDelete(p string) { os.Remove(p) }

// appSteps put ABA where people look for an installed program (on Windows,
// the "Installed apps" list and the Start menu), with an entry that runs
// `aba uninstall`. removeAppSteps undo it on uninstall. Linux has no such
// list for a program installed this way; a package (.deb, .rpm) will be what
// lists it, and a desktop entry is for a later milestone.
func appSteps(version string) []Step { return nil }
func removeAppSteps() []Step         { return nil }

// RefreshApp runs after an update: wherever the system lists ABA as an
// installed program, it now shows the new version.
func RefreshApp(version string) error {
	return platform.Unsupported("listing ABA as an installed program")
}

// permissionSteps run once the service is started: whatever the person at
// the screen has to allow for it to protect (on macOS, Full Disk Access).
// Nothing on Linux.
func permissionSteps() []Step { return nil }
