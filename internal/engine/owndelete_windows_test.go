package engine

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)


// You delete (or rename) one of your own baits in Explorer: it's noted in
// the history, nobody is interrupted, no phone alert, and the health check
// is told to put it back without an alert (OwnDeleted). Anything else
// deleting a bait is still told.
func TestOwnDeleteInExplorerIsQuiet(t *testing.T) {
	const bob = "S-1-5-21-1-2-3-1001"
	e, f := setup("balanced")
	e.cfg.User.SID = bob
	f.images[4000] = explorerExe
	signed(f, explorerExe, "Microsoft Windows")
	del := func(pid uint32, sid, path string) {
		a := ev(pid, f.images[pid], path, 0x10000)
		a.UserID = sid
		e.HandleAccess(a)
	}
	del(4000, bob, desktopBait)
	a := only(f)
	if a == nil || a.Kind != alerts.KindDelete || a.Status != alerts.StatusNoted || len(a.Actions) != 0 {
		t.Fatalf("alert: %+v", a)
	}
	if len(f.desktop) != 0 || len(f.phone) != 0 {
		t.Fatalf("popups %v, phone %v", f.desktop, f.phone)
	}
	// More of the same (emptying a folder) stays quiet, in the same note.
	del(4000, bob, awsBait)
	if len(f.desktop) != 0 || len(f.phone) != 0 || len(f.saved) != 1 {
		t.Fatalf("second delete: popups %v, phone %v, alerts %d", f.desktop, f.phone, len(f.saved))
	}
	if !e.OwnDeleted("desktop-passwords") || !e.OwnDeleted("aws") {
		t.Fatal("not on record as your own deletes")
	}
	if e.OwnDeleted("desktop-passwords") {
		t.Fatal("still on record after the health check took it")
	}

	// Explorer running as someone else (another account deleting your bait).
	e, f = setup("balanced")
	e.cfg.User.SID = bob
	f.images[4000] = explorerExe
	signed(f, explorerExe, "Microsoft Windows")
	del(4000, "S-1-5-21-1-2-3-1002", desktopBait)
	if len(f.desktop) != 1 || e.OwnDeleted("desktop-passwords") {
		t.Fatalf("another account's Explorer: popups %v", f.desktop)
	}

	// A copy of Explorer somewhere else, or unsigned: not the file manager.
	for _, c := range []struct{ image, signer string }{
		{`C:\Users\bob\Downloads\explorer.exe`, "Microsoft Windows"},
		{explorerExe, ""},
	} {
		e, f = setup("balanced")
		e.cfg.User.SID = bob
		f.images[4000] = c.image
		if c.signer != "" {
			signed(f, c.image, c.signer)
		}
		del(4000, bob, desktopBait)
		if len(f.desktop) == 0 || e.OwnDeleted("desktop-passwords") {
			t.Fatalf("%s (signer %q) deleting a bait was quiet", c.image, c.signer)
		}
	}
}
