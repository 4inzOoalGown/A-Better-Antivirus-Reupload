package main

import (
	"os"
	"runtime"
	"testing"
)

// The app's manifest (asInvoker, common controls 6, per-monitor DPI), icon
// and file properties come from rsrc_windows_<arch>.syso, which
// scripts/winres makes (they aren't kept in git). A build without them
// still runs, but isn't the app a release ships.
func TestResourcesAreMade(t *testing.T) {
	f := "rsrc_windows_" + runtime.GOARCH + ".syso"
	if fi, err := os.Stat(f); err != nil || fi.Size() < 1024 {
		t.Fatalf("%s is missing: run `go run ./scripts/winres` from the repository's root first (%v)", f, err)
	}
}
