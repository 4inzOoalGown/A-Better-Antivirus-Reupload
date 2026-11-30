// Command winres makes the Windows resources of aba.exe and aba-app.exe:
// cmd/aba/rsrc_windows_<arch>.syso and cmd/aba-app/rsrc_windows_<arch>.syso,
// which `go build` links in. They hold each program's icon, the app's
// manifest, and the file properties Windows shows under Properties > Details
// (A Better Antivirus, its makers, the project's address, the version), from
// cmd/aba/winres/winres.json and cmd/aba-app/winres/winres.json.
//
//	go run ./scripts/winres [-tag v1.2.3]
//
// Without -tag: the latest tag (git describe), as GoReleaser takes it, or
// v0.0.0 without one. The .syso files are made, never kept in git (see
// .gitignore): a release stamps them with its version, and GoReleaser
// refuses to build from a changed checkout. The same tag always gives the
// same bytes, so scripts/apphash (which runs this first) and GoReleaser's
// hook build the same aba-app.exe.
//
// Run it before building either program yourself: without it, aba.exe has
// no file properties, and the app has no icon or manifest.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func main() {
	tag := flag.String("tag", "", "the version (default: the latest tag, git describe --tags --abbrev=0)")
	flag.Parse()
	if err := run(*tag); err != nil {
		fmt.Fprintln(os.Stderr, "winres:", err)
		os.Exit(1)
	}
}

// Version is the version a tag gives the file properties: v1.2.3 -> 1.2.3.
func Version(tag string) string { return strings.TrimPrefix(tag, "v") }

func run(tag string) error {
	if tag == "" {
		out, err := exec.Command("git", "describe", "--tags", "--abbrev=0").Output()
		tag = strings.TrimSpace(string(out))
		if err != nil || tag == "" {
			tag = "v0.0.0"
		}
	}
	if strings.ContainsAny(tag, " \t\"'") {
		return fmt.Errorf("odd tag %q", tag)
	}
	v := Version(tag)
	for _, dir := range []string{"cmd/aba", "cmd/aba-app"} {
		cmd := exec.Command("go", "tool", "go-winres", "make", "--in", dir+"/winres/winres.json", "--out", dir+"/rsrc",
			"--arch", "amd64,arm64", "--product-version", v, "--file-version", v)
		// For this machine: the tool runs here, the files are for Windows.
		cmd.Env = append(os.Environ(), "GOOS=", "GOARCH=")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	fmt.Fprintln(os.Stderr, "winres: Windows resources for aba.exe and aba-app.exe, version "+v)
	return nil
}
