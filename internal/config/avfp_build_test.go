package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

// The built programs, not only the source: Go folds constant strings into
// one ("https://" + host + "/api/" with host a constant is one literal in
// the program), so a source that never spells a webhook's address out can
// still ship one. Builds aba.exe and aba-app.exe for Windows the way a
// release does and looks for Discord's API address in them, with or without
// a version (/api/v10/webhooks/). See TestNoWholeWebhookAddressShips.
func TestNoWebhookAddressInTheBuild(t *testing.T) {
	if testing.Short() {
		t.Skip("builds both programs")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bad := regexp.MustCompile(`(?i)discord(app)?\.com/api`)
	for _, b := range []struct {
		name, dir, pkg string
		tags           []string
	}{
		{"aba.exe", root, "./cmd/aba", nil},
		{"aba-app.exe", filepath.Join(root, "cmd", "aba-app"), ".", []string{"-tags", "desktop,production"}},
	} {
		out := filepath.Join(dir, b.name)
		args := append([]string{"build", "-trimpath", "-ldflags", "-s -w"}, b.tags...)
		cmd := exec.Command("go", append(args, "-o", out, b.pkg)...)
		cmd.Dir = b.dir
		cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0")
		if msg, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building %s: %v\n%s", b.name, err, msg)
		}
		bin, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if m := bad.FindAll(bin, 5); len(m) > 0 {
			t.Errorf("%s has Discord's API address in it (%q): antivirus engines take that for a Discord stealer; put it together at run time", b.name, m)
		}
	}
}
