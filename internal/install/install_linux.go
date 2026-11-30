package install

// What installing takes on Linux beyond the shared plan: finding out who is
// being protected (the person who ran sudo, not root), checking that this
// kernel can watch files, and the `aba` link on the PATH.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/fanwatch"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/selinux"
)

// CurrentUser resolves the user being protected: whoever ran the installer,
// not root, whom it runs as. In order: ABA_USER (a name, to say it outright),
// the account sudo or pkexec was called from, the account this login session
// belongs to.
func CurrentUser() (config.UserInfo, error) {
	var u *user.User
	if name := os.Getenv("ABA_USER"); name != "" {
		found, err := lookupUser(name)
		if err != nil {
			return config.UserInfo{}, fmt.Errorf("ABA_USER=%s: %w", name, err)
		}
		u = found
	}
	for _, v := range []string{"SUDO_UID", "PKEXEC_UID"} {
		if id := os.Getenv(v); u == nil && id != "" && id != "0" {
			u, _ = lookupUser(id)
		}
	}
	if u == nil {
		if b, err := os.ReadFile("/proc/self/loginuid"); err == nil {
			if id := strings.TrimSpace(string(b)); id != "0" && id != "4294967295" {
				u, _ = lookupUser(id)
			}
		}
	}
	if u == nil && os.Geteuid() != 0 {
		u, _ = user.Current()
	}
	if u == nil || u.Uid == "0" {
		return config.UserInfo{}, errors.New("couldn't tell whose files to protect: run it with sudo from that person's account, or name them with ABA_USER=<name> (protecting root's own account isn't supported yet)")
	}
	home := u.HomeDir
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		return config.UserInfo{}, fmt.Errorf("%s has no home folder (%s)", u.Username, home)
	}
	cfgHome, dataHome := filepath.Join(home, ".config"), filepath.Join(home, ".local", "share")
	dirs := xdgUserDirs(home, cfgHome, u.Uid)
	return config.UserInfo{
		SID: u.Uid, Name: u.Username, Profile: home,
		Desktop: dirs["DESKTOP"], Documents: dirs["DOCUMENTS"], Downloads: dirs["DOWNLOAD"],
		// The nearest things Linux has to AppData: where apps keep their
		// settings, and where they keep their data.
		RoamingAppData: cfgHome, LocalAppData: dataHome,
	}, nil
}

// lookupUser finds an account by name or numeric ID: in /etc/passwd, and
// failing that through the system's own lookup (accounts from a directory
// service aren't in the file).
func lookupUser(nameOrID string) (*user.User, error) {
	if _, err := strconv.Atoi(nameOrID); err == nil {
		if u, err := user.LookupId(nameOrID); err == nil {
			return u, nil
		}
	} else if u, err := user.Lookup(nameOrID); err == nil {
		return u, nil
	}
	for _, getent := range []string{"/usr/bin/getent", "/bin/getent"} {
		out, err := exec.Command(getent, "passwd", nameOrID).Output()
		if err != nil {
			continue
		}
		f := strings.Split(strings.TrimSpace(string(out)), ":") // name:x:uid:gid:gecos:home:shell
		if len(f) >= 6 {
			return &user.User{Username: f[0], Uid: f[2], Gid: f[3], Name: f[4], HomeDir: f[5]}, nil
		}
	}
	return nil, fmt.Errorf("no such account")
}

// xdgUserDirs reads where the user's Desktop, Documents and Downloads are
// (~/.config/user-dirs.dirs), falling back to the usual names. The file is
// the user's own, so what it says is only taken when it's a place of
// theirs: inside their home folder, or a folder that belongs to them, after
// following links (see theirs). Anything else (/etc/cron.d, $HOME/../..)
// falls back to the usual name. ABA then plants and writes there with that
// user's rights only (see baits.asPerson).
func xdgUserDirs(home, cfgHome, uid string) map[string]string {
	out := map[string]string{"DESKTOP": filepath.Join(home, "Desktop"), "DOCUMENTS": filepath.Join(home, "Documents"), "DOWNLOAD": filepath.Join(home, "Downloads")}
	b, err := baits.ReadUserFile(filepath.Join(cfgHome, "user-dirs.dirs"), 64<<10)
	if err != nil {
		return out
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		// XDG_DESKTOP_DIR="$HOME/Desktop"
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		k = strings.TrimSuffix(strings.TrimPrefix(k, "XDG_"), "_DIR")
		if _, known := out[k]; !ok || !known {
			continue
		}
		v = strings.Trim(v, `"`)
		switch {
		case v == "$HOME" || v == "$HOME/":
			continue // "no such folder": the home folder itself stands in
		case strings.HasPrefix(v, "$HOME/"):
			v = filepath.Join(home, v[len("$HOME/"):])
		case !filepath.IsAbs(v):
			continue
		}
		v = filepath.Clean(v)
		if theirs(home, v, uid) {
			out[k] = v
		}
	}
	return out
}

// theirs reports whether folder p is the user's: inside their home folder
// (not the home folder itself), or a folder they own, wherever links on the
// way lead (followed without opening anything).
func theirs(home, p, uid string) bool {
	if uid == "" || uid == "0" {
		return false // (root's account isn't protected: nothing of root's is "theirs")
	}
	inside := func(base, q string) bool {
		rel, err := filepath.Rel(base, q)
		return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, "../")
	}
	if !inside(home, p) {
		// Outside: only an existing folder of theirs.
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return false
		}
		var st unix.Stat_t
		return unix.Stat(real, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && strconv.FormatUint(uint64(st.Uid), 10) == uid
	}
	// Inside: the part that's there must still lead inside once links are
	// followed (or to a folder of theirs).
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return false
	}
	have, rest := p, ""
	for {
		if _, err := os.Lstat(have); err == nil {
			break
		}
		up := filepath.Dir(have)
		if up == have {
			return false
		}
		rest = filepath.Join(filepath.Base(have), rest)
		have = up
	}
	real, err := filepath.EvalSymlinks(have)
	if err != nil {
		return false
	}
	if inside(realHome, filepath.Join(real, rest)) {
		return true
	}
	var st unix.Stat_t
	return rest == "" && unix.Stat(real, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && strconv.FormatUint(uint64(st.Uid), 10) == uid
}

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
	steps := []Step{{Name: "Removing the frozen group", Soft: true, Run: func() (string, error) {
		err := procinfo.RemoveFreezer()
		os.RemoveAll(paths.RunDir())
		return "", err
	}}}
	if selinux.Enabled() {
		steps = append(steps, Step{Name: "Removing the SELinux label rule", Soft: true, Run: func() (string, error) {
			return "", selinux.UnlabelProgramDir(paths.InstallDir())
		}})
	}
	return steps
}

// labelSteps give the program files the label SELinux starts an ordinary
// service from (bin_t). Without it, on Fedora, RHEL and the like, systemd
// runs the service in its own domain, which may not watch files in a home
// folder: every bait fails with "permission denied" (see package selinux).
func labelSteps() []Step {
	if !selinux.Enabled() {
		return nil
	}
	// Soft: a label that can't be set is said, and the service tries again
	// itself when it starts (and `aba doctor` shows it), so setup goes on.
	return []Step{{Name: "Labelling the program for SELinux", Soft: true, Run: func() (string, error) {
		return selinux.LabelProgramDir(paths.InstallDir())
	}}}
}

// LabelProgramFiles runs after an update put new program files in place:
// anything there without the program's SELinux label (an install from
// before ABA labelled it, or a full relabel of the system) gets it, before
// the service is started from them.
func LabelProgramFiles() (string, error) {
	if len(selinux.Mislabelled(paths.InstallDir())) == 0 {
		return "", nil
	}
	return selinux.LabelProgramDir(paths.InstallDir())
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
// Nothing has to be allowed on Linux, but a security policy can still stop
// the service from watching (SELinux, see labelSteps): this waits for the
// service's first check and says what it found, so that setup doesn't end
// with "installed" over baits nothing watches.
func permissionSteps() []Step {
	return []Step{{Name: "Checking that the service watches the baits", Soft: true, Run: func() (string, error) {
		for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
			st, err := config.LoadState()
			if err != nil {
				continue
			}
			if len(st.Baits) == 0 {
				return "no baits to watch", nil
			}
			for _, h := range st.Health {
				if h.Name == "Watching baits" {
					if h.OK {
						return h.Detail, nil
					}
					return "", errors.New(h.Detail)
				}
			}
		}
		return "the service hasn't finished its first check yet: `sudo aba doctor` shows it in a minute", nil
	}}}
}

// tidyAfterData: the data folder has nothing around it of ABA's to remove.
func tidyAfterData() {}
