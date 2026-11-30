package procinfo

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// CurrentDir reads the folder a process runs in; Modules lists what it loaded.
func TestCurrentDirAndModules(t *testing.T) {
	dir := t.TempDir()
	c := exec.Command(`C:\Windows\System32\PING.EXE`, "-n", "30", "127.0.0.1")
	c.Dir = dir
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	pid := uint32(c.Process.Pid)
	var got string
	for i := 0; i < 50 && got == ""; i++ {
		got = CurrentDir(pid)
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.EqualFold(filepath.Clean(got), filepath.Clean(dir)) {
		t.Errorf("CurrentDir = %q, want %q", got, dir)
	}
	var mods []string
	for i := 0; i < 50; i++ {
		var err error
		if mods, err = Modules(pid); err == nil && len(mods) > 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	found := map[string]bool{}
	for _, m := range mods {
		found[strings.ToLower(filepath.Base(m))] = true
	}
	if !found["ping.exe"] || !found["ntdll.dll"] || !found["kernel32.dll"] {
		t.Errorf("Modules = %q", mods)
	}
	if CurrentDir(0xFFFFFFF0) != "" {
		t.Error("a process that doesn't exist has a folder")
	}
}
