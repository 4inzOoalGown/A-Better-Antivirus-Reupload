package appapi

import (
	"reflect"
	"strings"
	"testing"
)

func unixStyle(t *testing.T) {
	old := unixPaths
	unixPaths = true
	t.Cleanup(func() { unixPaths = old })
}

func TestUnixPaths(t *testing.T) {
	unixStyle(t)
	good := map[string][]string{
		`/home/sam/Documents/bank logins.txt`: {"bait", "add", "--file", "--json", "--yes", "--", "/home/sam/Documents/bank logins.txt"},
		`/Users/sam/Desktop/keys.txt`:         {"bait", "add", "--file", "--json", "--yes", "--", "/Users/sam/Desktop/keys.txt"},
	}
	for p, want := range good {
		inv, err := Prepare(ActBaitAddFile, "", p, parityExists)
		if err != nil || !reflect.DeepEqual(inv.Args, want) {
			t.Errorf("%s: %q %v", p, inv.Args, err)
		}
	}
	for _, p := range []string{"", "x.txt", "home/sam/x.txt", "/x.txt", "/home/x", "/home/sam/", "/home//sam/x.txt", "/home/sam/./x.txt",
		"/home/sam/../../etc/shadow", `/home/sam\x.txt`, "/home/sam/*.txt", "/home/sam/x\x00.txt", "/home/sam/to\u202etxt.exe",
		"/etc/passwd2/x", "/usr/local/x/y", "/var/lib/file-access-monitor/config.json", "/System/Library/x", "/Library/Keychains/x",
		"/library/keychains/x", "/private/etc/x", "/Applications/ABA.app/x", "/tmp/sam/x.txt", "/home/sam/" + strings.Repeat("a", 1100),
		`C:\Users\sam\x.txt`} {
		if _, err := Prepare(ActBaitAddFile, "", p, parityExists); err == nil {
			t.Errorf("bait-add-file %q allowed", p)
		}
	}
	for p, want := range map[string]string{
		`{"path":"/usr/bin/rsync","signer":"rsync","note":"backup"}`: "ignore add --signer=rsync --note=backup --json --yes -- /usr/bin/rsync",
		`{"path":"/home/*/.local/bin/sync-tool"}`:                    "ignore add --json --yes -- /home/*/.local/bin/sync-tool",
		`{"path":"**/backup-agent"}`:                                 "ignore add --json --yes -- **/backup-agent",
		`{"path":"/Applications/Backup.app/Contents/MacOS/Backup"}`:  "ignore add --json --yes -- /Applications/Backup.app/Contents/MacOS/Backup",
	} {
		inv, err := Prepare(ActIgnoreAdd, "", p, parityExists)
		if err != nil || strings.Join(inv.Args, " ") != want {
			t.Errorf("%s: %q %v", p, inv.Args, err)
		}
	}
	for _, p := range []string{`{"path":"*"}`, `{"path":"**/*"}`, `{"path":"/usr/bin/*"}`, `{"path":"/**"}`, `{"path":"**/ab"}`, `{"path":"rsync"}`,
		`{"path":"/usr/../bin/x"}`, `{"path":"/usr/bin/"}`, `{"path":"C:\\x\\tool.exe"}`, `{"path":"/usr/bin\\rsync"}`, `{"path":"/usr/bin/rs\u202eync"}`,
		`{"path":"**\\tool"}`} {
		if _, err := Prepare(ActIgnoreAdd, "", p, parityExists); err == nil {
			t.Errorf("ignore-add %s allowed", p)
		}
	}
}
