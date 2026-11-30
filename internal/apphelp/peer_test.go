//go:build linux || darwin

package apphelp

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// The kernel's word for who's on the other end: this test process itself.
func TestPeerOfThisProcess(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "aph")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "s"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", filepath.Join(dir, "s"))
		if err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			c.Read(buf)
		}
	}()
	c, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	p, err := peerOf(c)
	if err != nil {
		t.Fatal(err)
	}
	if p.PID != os.Getpid() || p.UID != uint32(os.Getuid()) || p.Start == 0 {
		t.Errorf("peer %+v, want pid %d uid %d", p, os.Getpid(), os.Getuid())
	}
	self, _ := os.Executable()
	a, _ := filepath.EvalSymlinks(self)
	b, _ := filepath.EvalSymlinks(p.Exe)
	if a != b {
		t.Errorf("program %q, want %q", p.Exe, self)
	}
	// A program of this user's (the test binary) is not the root-owned app.
	if os.Getuid() != 0 && sameProgram(p.Exe, self) {
		t.Error("a program that isn't root's passed as the app")
	}
}
