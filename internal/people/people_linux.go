package people

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// order: the session's login UID (which su and sudo keep: the person who
// signed in, even after `su admin` and sudo), the account at the start of
// the chain of processes, the account sudo or pkexec was called from.
func order() []func() string {
	return []func() string{loginUID, sessionPerson, env("SUDO_UID"), env("PKEXEC_UID")}
}

func loginUID() string {
	b, err := os.ReadFile("/proc/self/loginuid")
	if err != nil {
		return ""
	}
	if id := strings.TrimSpace(string(b)); id != "4294967295" {
		return id
	}
	return ""
}

func folders(home string) config.UserInfo {
	cfgHome, dataHome := filepath.Join(home, ".config"), filepath.Join(home, ".local", "share")
	dirs := xdgUserDirs(home, cfgHome)
	return config.UserInfo{
		Profile: home, Desktop: dirs["DESKTOP"], Documents: dirs["DOCUMENTS"], Downloads: dirs["DOWNLOAD"],
		// The nearest things Linux has to AppData: where apps keep their
		// settings, and where they keep their data.
		RoamingAppData: cfgHome, LocalAppData: dataHome,
	}
}

// xdgUserDirs reads where the user's Desktop, Documents and Downloads are
// (~/.config/user-dirs.dirs), falling back to the usual names. The file is
// the user's own: what it says is only ever used as a place to plant a bait
// with that user's rights.
func xdgUserDirs(home, cfgHome string) map[string]string {
	out := map[string]string{"DESKTOP": filepath.Join(home, "Desktop"), "DOCUMENTS": filepath.Join(home, "Documents"), "DOWNLOAD": filepath.Join(home, "Downloads")}
	f, err := os.Open(filepath.Join(cfgHome, "user-dirs.dirs"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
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
		out[k] = filepath.Clean(v)
	}
	return out
}
