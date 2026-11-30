// Command apphash builds the desktop app (cmd/aba-app) for both Windows
// architectures exactly as .goreleaser.yaml does, and prints what the
// release build of aba.exe needs to know about them, as environment
// variable lines for $GITHUB_ENV:
//
//	GORELEASER_CURRENT_TAG=v1.2.3
//	ABA_APP_SHA256_AMD64=<pehash digest>
//	ABA_APP_SHA256_ARM64=<pehash digest>
//
// aba.exe carries both digests (install.appSHA256, set by the ldflags in
// .goreleaser.yaml) and installs only an aba-app.exe that matches: whatever
// else is next to it (a program dropped into the download folder while
// Windows asked for permission) is refused. Go builds are reproducible, so
// GoReleaser's own build of the app comes out the same; installer/build
// checks that it did (a release fails rather than ship an aba.exe that
// refuses its own app).
//
//	go run ./scripts/apphash [-tag v1.2.3] >> $GITHUB_ENV
//
// Without -tag: the latest tag (git describe), as GoReleaser takes it.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/pehash"
)

func main() {
	tag := flag.String("tag", "", "the release's tag (default: the latest, git describe --tags --abbrev=0)")
	flag.Parse()
	if err := run(*tag); err != nil {
		fmt.Fprintln(os.Stderr, "apphash:", err)
		os.Exit(1)
	}
}

func run(tag string) error {
	if tag == "" {
		out, err := exec.Command("git", "describe", "--tags", "--abbrev=0").Output()
		if err != nil {
			return fmt.Errorf("git describe: %w", err)
		}
		tag = strings.TrimSpace(string(out))
	}
	if tag == "" || strings.ContainsAny(tag, " \t\"'") {
		return fmt.Errorf("odd tag %q", tag)
	}
	// The app's resources (icon, manifest, file properties with this
	// version) first, as GoReleaser's hook makes them: the same tag gives
	// the same bytes, so GoReleaser builds this very app.
	winres := exec.Command("go", "run", "./scripts/winres", "-tag", tag)
	winres.Stdout, winres.Stderr = os.Stderr, os.Stderr
	if err := winres.Run(); err != nil {
		return fmt.Errorf("making the Windows resources: %w", err)
	}
	tmp, err := os.MkdirTemp("", "apphash-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	lines := []string{"GORELEASER_CURRENT_TAG=" + tag}
	for _, arch := range []string{"amd64", "arm64"} {
		exe := filepath.Join(tmp, "aba-app-"+arch+".exe")
		// The same as the aba-app build in .goreleaser.yaml.
		cmd := exec.Command("go", "build", "-trimpath", "-tags", "desktop,production",
			"-ldflags", "-s -w -H=windowsgui -X main.version="+tag, "-o", exe, ".")
		cmd.Dir = filepath.Join("cmd", "aba-app")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=windows", "GOARCH="+arch)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("building the %s app: %w", arch, err)
		}
		b, err := os.ReadFile(exe)
		if err != nil {
			return err
		}
		d, err := pehash.Digest(b)
		if err != nil {
			return err
		}
		lines = append(lines, "ABA_APP_SHA256_"+strings.ToUpper(arch)+"="+d)
	}
	fmt.Println(strings.Join(lines, "\n"))
	return nil
}
