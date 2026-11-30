package engine

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A signed program in a user folder whose loaded DLLs ABA couldn't all
// check (one held, the list unfinished) is judged as if one were the
// stealer's: what can't be told counts against it.
func TestSideloadUnsureIsCritical(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\Downloads\Setup\VendorUpdater.exe`
	signed(f, img, "Vendor Inc")
	f.sideUnsure[100] = "ABA couldn't check version.dll (another program is holding it, so ABA didn't wait for it)"
	f.sideDLL[100] = `C:\Users\bob\Downloads\Setup\version.dll`
	e.HandleAccess(ev(100, img, desktopBait, 1))
	a := only(f)
	if a == nil || a.Tier != config.TierCritical || !a.Did(config.ActionFreeze) || !strings.Contains(a.Summary, "couldn't check version.dll") {
		t.Fatalf("%+v", a)
	}
}

// The program's own fingerprint and download mark aren't read before the
// alert (its file is its choice: held, padded, behind a link); they're
// added once it's out, from the safe look.
func TestProgramFingerprintAfterTheAlert(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	f.images[100] = img
	f.hashes[img] = "ff00"
	e.HandleAccess(ev(100, img, desktopBait, 1))
	f.mu.Lock()
	first := *only(f).Process
	f.mu.Unlock()
	if first.SHA256 != "" {
		t.Fatalf("fingerprinted before the alert: %q", first.SHA256)
	}
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.SHA256 != "" })
	if a.Process.SHA256 != "ff00" {
		t.Fatalf("fingerprint %q", a.Process.SHA256)
	}
}

// A read noted quietly (no popup, nothing frozen) gets its program's
// details all the same.
func TestQuietAlertGetsDetails(t *testing.T) {
	e, f := setup("balanced")
	f.images[3000] = edgeExe
	signed(f, edgeExe, "Microsoft Corporation")
	f.hashes[edgeExe] = "ed6e"
	e.HandleAccess(ev(3000, edgeExe, desktopBait, 1))
	a := savedWhere(t, f, func(a *alerts.Alert) bool { return a.Process.SHA256 != "" })
	if a.Status != alerts.StatusNoted || a.Process.SHA256 != "ed6e" || len(f.desktop) != 0 {
		t.Fatalf("status %s sha %q popups %v", a.Status, a.Process.SHA256, f.desktop)
	}
}

// ProcessDetails (before the alert) reads nothing of the program's file:
// no fingerprint, no download mark.
func TestProcessDetailsReadsNoFile(t *testing.T) {
	c := exec.Command(`C:\Windows\System32\PING.EXE`, "-n", "20", "127.0.0.1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	time.Sleep(200 * time.Millisecond)
	p := &alerts.Process{PID: uint32(c.Process.Pid), Image: `C:\Windows\System32\PING.EXE`}
	ProcessDetails(p.PID, p)
	if p.SHA256 != "" || p.Origin != nil {
		t.Fatalf("read before the alert: sha %q origin %+v", p.SHA256, p.Origin)
	}
	if p.CommandLine == "" {
		t.Error("the command line is still read")
	}
}
