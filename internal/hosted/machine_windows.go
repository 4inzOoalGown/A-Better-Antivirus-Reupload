package hosted

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// Machine works out what image (a host program running as the account
// userSID, in the folder cwd) was told to run by cmdline, on this
// computer: the Windows folder and PATH from the machine's own settings
// (never the environment), COM objects from the registry. Files are only
// asked for their attributes.
func Machine(image, cmdline, cwd, userSID string) *Target {
	m := sysenv.Machine().Defaults()
	env := Env{WinDir: m.SystemRoot, Cwd: cwd, IsFile: isFile}
	env.HostDir = join(m.SystemRoot, "System32")
	if d := filepath.Dir(image); inWindows(d, env) {
		env.HostDir = d
	}
	for _, d := range strings.Split(m.Path, ";") {
		if d = strings.TrimRight(strings.TrimSpace(d), `\`); len(d) >= 3 && d[1] == ':' && d[2] == '\\' {
			env.Path = append(env.Path, d)
		}
	}
	wow := strings.EqualFold(filepath.Base(env.HostDir), "SysWOW64")
	env.CLSID = func(id string) string { return inproc(id, userSID, wow, m.Vars()) }
	return Find(image, cmdline, env)
}

// isFile asks for attributes only: nothing is read, no oplock broken, and
// a link isn't followed (it could lead to another computer).
func isFile(p string) bool {
	fi, err := os.Lstat(p)
	return err == nil && fi.Mode().IsRegular()
}

// inproc is the DLL registered for COM class id: the person's own
// registration first (Windows prefers it, and it's how COM hijacks work),
// then the machine's.
func inproc(id, userSID string, wow bool, vars map[string]string) string {
	type place struct {
		root registry.Key
		path string
	}
	var places []place
	if userSID != "" && !strings.ContainsAny(userSID, `\/`) {
		places = append(places, place{registry.USERS, userSID + `_Classes\CLSID\` + id + `\InprocServer32`},
			place{registry.USERS, userSID + `\Software\Classes\CLSID\` + id + `\InprocServer32`})
	}
	if wow {
		places = append(places, place{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Classes\CLSID\` + id + `\InprocServer32`})
	}
	places = append(places, place{registry.LOCAL_MACHINE, `SOFTWARE\Classes\CLSID\` + id + `\InprocServer32`})
	for _, pl := range places {
		k, err := registry.OpenKey(pl.root, pl.path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := k.GetStringValue("")
		k.Close()
		if err != nil || strings.TrimSpace(v) == "" {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		if x, ok := sysenv.Expand(v, vars); ok {
			return x
		}
		return v
	}
	return ""
}
