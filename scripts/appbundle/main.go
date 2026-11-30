//go:build darwin

// Command appbundle makes the macOS desktop app's bundle (ABA.app) around
// an app program, exactly as `aba install` and updates make it
// (install.InfoPlist, install.Icns): the release's .pkg carries this one.
//
//	go run ./scripts/appbundle -version v1.2.3 -exe aba-app -out <dir>/ABA.app
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

func main() {
	version := flag.String("version", "", "the release's tag")
	exe := flag.String("exe", "", "the app program")
	out := flag.String("out", "", "the bundle to make (…/ABA.app)")
	flag.Parse()
	if *version == "" || *exe == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*version, *exe, *out); err != nil {
		fmt.Fprintln(os.Stderr, "appbundle:", err)
		os.Exit(1)
	}
}

func run(version, exe, out string) error {
	prog, err := os.ReadFile(exe)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(out); err != nil {
		return err
	}
	for _, f := range []struct {
		rel  string
		data []byte
		mode os.FileMode
	}{
		{"Contents/Info.plist", []byte(install.InfoPlist(version)), 0o644},
		{"Contents/Resources/aba.icns", install.Icns(), 0o644},
		{"Contents/MacOS/" + paths.AppExe, prog, 0o755},
	} {
		p := filepath.Join(out, f.rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}
