package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const rundll32 = `C:\Windows\System32\rundll32.exe`

// savedWith waits for the alert to be saved with what it loaded.
func savedWith(t *testing.T, f *fakeOps) *alerts.Alert {
	t.Helper()
	for i := 0; i < 300; i++ {
		f.mu.Lock()
		for _, a := range f.saved {
			if a.Process != nil && a.Process.Modules != nil {
				f.mu.Unlock()
				return a
			}
		}
		f.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no alert saved with its loaded modules")
	return nil
}

// A caught rundll32: the DLL it ran is fingerprinted and checked like the
// program itself; while it's frozen, the add-ons that aren't Windows' own
// (nor Microsoft's) are listed, unsigned first, and who signed what started it.
func TestHostProgramPayloadAndModules(t *testing.T) {
	e, f := setup("balanced")
	dir := t.TempDir()
	dll := filepath.Join(dir, "evil.dll")
	other := filepath.Join(dir, "zlib1.dll")
	for _, p := range []string{dll, other} {
		if err := os.WriteFile(p, []byte("MZ fake"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scanner := `C:\Program Files\ESET\ESET Security\ecmds.exe`
	vendorDLL := `C:\Program Files\ESET\ESET Security\eamsi.dll`
	office := `C:\Program Files\Microsoft Office\root\Office16\mso.dll`
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows", Catalog: true}
	f.sigs[scanner] = provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}
	f.sigs[vendorDLL] = provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}
	f.sigs[office] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Corporation"}
	f.hashes[dll] = "aa11"
	f.hashes[other] = "bb22"
	f.modules = []string{rundll32, `C:\Windows\System32\ntdll.dll`, `C:\Windows\System32\kernel32.dll`, dll, vendorDLL, office, other,
		`C:\Windows\WinSxS\amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.1_none\comctl32.dll`}
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.CommandLine = `rundll32.exe "` + dll + `",Start`
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: dll, Entry: "Start"}
		p.Parents = []procinfo.Parent{{PID: 50, Image: scanner}, {PID: 4, Image: `C:\Windows\explorer.exe`}}
	}
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	a := savedWith(t, f)
	p := a.Process
	if h := p.Hosted; h.SHA256 != "aa11" || h.Signature == nil || h.Signature.Valid || h.Bait != "" {
		t.Fatalf("hosted = %+v", h)
	}
	var got []string
	for _, m := range p.Modules {
		got = append(got, m.Path)
	}
	want := []string{other, vendorDLL} // unsigned first; not the DLL it ran (listed on its own), Windows' or Microsoft's
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("modules = %q, want %q", got, want)
	}
	if p.Modules[0].SHA256 != "bb22" || p.ModulesMore != 0 {
		t.Errorf("modules = %+v, more %d", p.Modules, p.ModulesMore)
	}
	if p.Parents[0].Signer != "ESET, spol. s r.o." {
		t.Errorf("parents = %+v", p.Parents)
	}
	if l := alerts.SecurityLines(p); len(l) != 1 {
		t.Errorf("security lines = %q", l)
	}
}

// What a host program was told to run that is one of ABA's baits is named,
// never opened (no fingerprint, no signature check).
func TestHostProgramPayloadIsABait(t *testing.T) {
	e, f := setup("balanced")
	f.images[100] = rundll32
	f.sigs[rundll32] = provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	f.hashes[desktopBait] = "must not be asked"
	f.forensics = func(pid uint32, p *alerts.Process) {
		p.Hosted = &alerts.Hosted{Kind: "dll", Path: desktopBait, Entry: "Start"}
	}
	e.HandleAccess(ev(100, rundll32, desktopBait, 1))
	a := only(f)
	if h := a.Process.Hosted; h == nil || h.Bait == "" || h.SHA256 != "" || h.Signature != nil {
		t.Fatalf("hosted = %+v", h)
	}
}

// Many add-ons: the list stops at alerts.MaxModules and counts the rest.
func TestModulesCapped(t *testing.T) {
	e, f := setup("balanced")
	img := `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`
	f.images[100] = img
	for i := 0; i < alerts.MaxModules+7; i++ {
		f.modules = append(f.modules, filepath.Join(`C:\Users\bob\AppData\Local\Temp\x`, "m"+string(rune('a'+i%26))+string(rune('a'+i/26))+".dll"))
	}
	e.HandleAccess(ev(100, img, desktopBait, 1))
	a := savedWith(t, f)
	if len(a.Process.Modules) != alerts.MaxModules || a.Process.ModulesMore != 7 {
		t.Fatalf("modules %d, more %d", len(a.Process.Modules), a.Process.ModulesMore)
	}
}
