package svcctl

import "testing"

// `aba doctor` shows the program the daemon runs: the one ABA wrote there.
func TestProgramOfTheDaemon(t *testing.T) {
	exe := "/Library/Application Support/File Access Monitor/File Access Monitor.app/Contents/MacOS/famsvc"
	if got, err := programArg(plistText(exe)); err != nil || got != exe {
		t.Fatalf("%q, %v", got, err)
	}
	if got, _ := programArg(plistText("/tmp/a&b/famsvc")); got != "/tmp/a&b/famsvc" {
		t.Fatalf("escaped: %q", got)
	}
}
