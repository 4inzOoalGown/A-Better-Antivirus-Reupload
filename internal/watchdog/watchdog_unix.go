//go:build linux || darwin

package watchdog

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// shQuote is s as one word for the shell.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// checkScript is the check, in the shell: running tells whether the service
// is running (a shell condition), notify shows the message (in $msg), and
// installed is a file that's there while the check is (it says nothing once
// uninstalling took it away, while it waited).
func checkScript(running, notify, installed string) string {
	return `# A Better Antivirus: the "ABA isn't running" check. Run as you (no
# administrator rights) when you log in and every hour, by the system's own
# scheduler, so it works even if ABA's programs are gone. It only reads the
# service's state and shows a message: it changes nothing.
prog=` + shQuote(paths.InstalledService()) + `
problem() {
	if [ ! -x "$prog" ]; then echo "can't run: its program is gone ($prog). Another antivirus may have removed it"; return; fi
	` + running + ` || echo "isn't running"
}
p=$(problem)
if [ -n "$p" ]; then sleep ` + fmt.Sprint(recheck) + `; p=$(problem); fi
[ -n "$p" ] || exit 0
[ -e ` + shQuote(installed) + ` ] || exit 0
msg="Its background service (` + paths.ServiceDisplayName + `) $p. If you didn't do this on purpose, install ABA again: it repairs ABA and keeps your settings. If you can't, ask whoever looks after this ` + "computer" + `."
echo "` + Message + ` $msg" >&2
` + notify + `
exit 0 # (said in the log above even where no desktop shows notifications)
`
}

func writeIfChanged(p string, b []byte, mode os.FileMode) error {
	if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, b) {
		return os.Chmod(p, mode)
	}
	tmp := p + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	os.Chown(tmp, 0, 0)
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
