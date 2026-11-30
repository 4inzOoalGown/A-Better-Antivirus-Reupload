//go:build linux || darwin

package watchdog

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The check is a shell script the shell accepts, about ABA's own program.
func TestScriptIsShell(t *testing.T) {
	s := script()
	cmd := exec.Command("/bin/sh", "-n")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s\n%s", err, out, s)
	}
	if !strings.Contains(s, shQuote(paths.InstalledService())) || !strings.Contains(s, Message) {
		t.Fatalf("script:\n%s", s)
	}
}

// The check, run for real with a program that doesn't exist and a fake
// notifier: it waits, looks again, then says what's wrong.
func TestScriptSaysWhy(t *testing.T) {
	s := strings.Replace(checkScript("false", `echo "NOTIFY: $msg"`, "/"), "sleep 90", "sleep 0", 1)
	s = strings.Replace(s, "prog="+shQuote(paths.InstalledService()), "prog=/nonexistent/famsvc", 1)
	out, err := exec.Command("/bin/sh", "-c", s).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), "NOTIFY: Its background service") || !strings.Contains(string(out), "its program is gone (/nonexistent/famsvc)") {
		t.Fatalf("output: %s", out)
	}
	// Running: says nothing.
	s = strings.Replace(checkScript("true", `echo "NOTIFY: $msg"`, "/"), "prog="+shQuote(paths.InstalledService()), "prog=/bin/sh", 1)
	out, err = exec.Command("/bin/sh", "-c", s).CombinedOutput()
	if err != nil || strings.Contains(string(out), "NOTIFY") {
		t.Fatalf("running: %v: %s", err, out)
	}
}

// Uninstalled while it waited: nothing said.
func TestScriptQuietOnceUninstalled(t *testing.T) {
	s := strings.Replace(checkScript("false", `echo "NOTIFY: $msg"`, "/nonexistent/agent"), "sleep 90", "sleep 0", 1)
	out, err := exec.Command("/bin/sh", "-c", s).CombinedOutput()
	if err != nil || strings.Contains(string(out), "NOTIFY") {
		t.Fatalf("%v: %s", err, out)
	}
}
