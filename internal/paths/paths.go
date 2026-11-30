// Package paths centralises every on-disk location and name ABA uses.
//
// The installed footprint deliberately uses neutral names ("File Access Monitor")
// so that a stealer enumerating services or Program Files does not immediately
// spot a honeypot tool and skip its file-grabbing stage. This is low-profile,
// not hidden: everything is documented and visible to an administrator.
//
// Where things live, and how the operating system compares file names, is in
// paths_<os>.go: InstallDir, DataDir, the program file names, Long, FileID and
// whether names are compared ignoring case.
package paths

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	ProductName = "ABA"

	ServiceName        = "FileAccessMonitor"
	ServiceDisplayName = "File Access Monitor"
	// Anything running as you can read a service's description. It used to say
	// "watches decoy files": no need to tell a stealer what this is in so many words.
	ServiceDescription = "Monitors file access and reports unusual activity."
)

func InstalledCLI() string     { return filepath.Join(InstallDir(), CLIExe) }
func InstalledService() string { return filepath.Join(InstallDir(), ServiceExe) }

// InstalledApp is the desktop app's program, when it's installed: next to
// the CLI, in the admin-only install folder (Windows, Linux), or inside
// /Applications/ABA.app (macOS; paths_<os>.go).
func InstalledApp() string { return installedApp() }

func ConfigFile() string  { return filepath.Join(DataDir(), "config.json") }
func StateFile() string   { return filepath.Join(DataDir(), "state.json") }
func SecretsFile() string { return filepath.Join(DataDir(), "secrets.json") } // admin-only, and encrypted where the OS offers it
func AlertsDir() string   { return filepath.Join(DataDir(), "alerts") }

// EvidenceDir holds what the autopsy of a caught program saved (one folder
// per alert): admin-only, like everything in the data folder but public/.
func EvidenceDir() string { return filepath.Join(DataDir(), "evidence") }
func LogFile() string     { return filepath.Join(DataDir(), "service.log") }
func TestFile() string    { return filepath.Join(DataDir(), "pending-test.json") }

// ClipboardTestFile is how a bait put out for `aba clipboard test` went, when
// the guard caught nothing (clipbait.TestResult).
func ClipboardTestFile() string { return filepath.Join(DataDir(), "clipboard-test.json") }

// AppDir is the desktop app's own corner of the (admin-only) data folder.
// (Not its WebView2 profile: WebView2 runs its browser processes with the
// person's ordinary rights even for an elevated app, so the profile has to
// be somewhere they can write; see appsec.WebViewDir.)
func AppDir() string { return filepath.Join(DataDir(), "app") }

// AppShownFile is where the app, started by the service for alert id in a
// session, says it showed its window (or handed the alert to the copy
// already open there). Until it does, the service has the popup ready.
func AppShownFile(session uint32, id string) string {
	return filepath.Join(AppDir(), fmt.Sprintf("shown-%d-%s", session, id))
}

// AppWelcomedFile is there once the app's welcome tour was seen (or
// skipped) on this PC. In the admin-only folder: nothing running as the
// person can make the tour come back, or keep it away.
func AppWelcomedFile() string { return filepath.Join(AppDir(), "welcomed") }

// TourFile lists what a first install left for the app's welcome tour to
// ask (phone alerts, the traps, NetShield, updates: package tour). In the
// admin-only data folder, like the settings it stands for.
func TourFile() string { return filepath.Join(DataDir(), "welcome-tour.json") }

// WhatsNewFile remembers which of the app's "What's new" items (package
// whatsnew) this PC was shown. In the admin-only data folder, like the
// welcome tour's file: nothing running as the person can bring the card
// back, or keep it away.
func WhatsNewFile() string { return filepath.Join(DataDir(), "whats-new.json") }

// ToastAppID is the name Windows shows ABA's notifications under (with its
// icon): registered by the install (package install), used by package
// notify.
const ToastAppID = "ABA.ABetterAntivirus"

// AppOpenRequestFile is where a second start of the app in a session leaves
// its alert for the copy already open there.
func AppOpenRequestFile(session uint32) string {
	return filepath.Join(AppDir(), fmt.Sprintf("open-request-%d.json", session))
}

// PublicDir is the one corner of the data folder anyone may read.
func PublicDir() string        { return filepath.Join(DataDir(), "public") }
func PublicStatusFile() string { return filepath.Join(PublicDir(), "status.json") }

// Clean normalises a path for comparison (ignoring case where the operating
// system does).
func Clean(p string) string {
	p = filepath.Clean(p)
	if foldCase {
		p = strings.ToLower(p)
	}
	return p
}

// Same reports whether two paths refer to the same location.
func Same(a, b string) bool { return Clean(a) == Clean(b) }

// Under reports whether p is inside dir.
func Under(p, dir string) bool {
	if dir == "" {
		return false
	}
	p, dir = Clean(p), Clean(dir)
	if !strings.HasSuffix(dir, string(filepath.Separator)) {
		dir += string(filepath.Separator)
	}
	return strings.HasPrefix(p, dir)
}

// Key is the canonical form used to look paths up in maps.
func Key(p string) string { return Clean(Long(p)) }

// FoldsCase reports whether this operating system's file names ignore case
// (so a command line naming them does too).
func FoldsCase() bool { return foldCase }

// WinName reports what's wrong with name as one part of a Windows path ABA
// makes or changes as administrator: empty, "." or "..", a character Windows
// doesn't allow (":" would name an alternate data stream), a trailing dot or
// space (Windows drops them, so the name isn't what it looks like), or a
// device's name (NUL, COM1, CON.txt…, which Windows opens as the device).
// Pure: tested on every system.
func WinName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("the path has an empty or odd part (%q)", name)
	}
	if len(name) > 255 {
		return fmt.Errorf("%q is too long for a file name", name)
	}
	for _, r := range name {
		if r < 0x20 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return fmt.Errorf("%q has a character a file name can't have", name)
		}
	}
	if strings.TrimRight(name, ". ") != name {
		return fmt.Errorf("%q ends in a dot or a space", name)
	}
	base := name
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return fmt.Errorf("%q is the name of a device on Windows", name)
	}
	if len(base) >= 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		if n := base[3:]; n == "¹" || n == "²" || n == "³" || (len(n) == 1 && n[0] >= '0' && n[0] <= '9') {
			return fmt.Errorf("%q is the name of a device on Windows", name)
		}
	}
	return nil
}

// errNotRegular: OpenRegular found something other than an ordinary file.
var errNotRegular = errors.New("not an ordinary file")

// InRecycleBin reports whether p is in a Windows drive's Recycle Bin
// (C:\$Recycle.Bin\…).
func InRecycleBin(p string) bool {
	return len(p) > 3 && p[1] == ':' && strings.HasPrefix(strings.ToLower(p[2:]), `\$recycle.bin\`)
}
