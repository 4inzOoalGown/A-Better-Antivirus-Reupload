package alerts

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestHostedLine(t *testing.T) {
	unsigned := &provenance.Result{}
	eset := &provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}
	for _, c := range []struct {
		h    Hosted
		want string
	}{
		{Hosted{Kind: "dll", Path: `C:\T\foo.dll`, Entry: "Start", Signature: unsigned}, `Ran this DLL: C:\T\foo.dll, function Start (not signed)`},
		{Hosted{Kind: "dll", Path: `C:\T\foo.dll`, Entry: "#1", Signature: eset}, `Ran this DLL: C:\T\foo.dll, function #1 (signed by ESET, spol. s r.o.)`},
		{Hosted{Kind: "dll", Path: `C:\T\foo.dll`, Signature: &provenance.Result{Signed: true}}, `Ran this DLL: C:\T\foo.dll (its signature doesn't check out)`},
		{Hosted{Kind: "dll", Path: `C:\T\gone.dll`, Entry: "S", Missing: true}, `Ran this DLL: C:\T\gone.dll, function S (it isn't there now: deleted since, or not a file at all)`},
		{Hosted{Kind: "dll", Path: `\\evil\share\x.dll`, Remote: true}, `Ran this DLL: \\evil\share\x.dll (on another computer (or not a plain file): ABA didn't look at it)`},
		{Hosted{Kind: "dll", Path: `C:\Users\bob\Desktop\passwords.txt`, Bait: "desktop-passwords"}, `Ran this DLL: C:\Users\bob\Desktop\passwords.txt (that's one of ABA's baits)`},
		{Hosted{Kind: "cpl", Path: `C:\T\x.cpl`, Via: "shell32.dll,Control_RunDLL", Signature: unsigned}, `Ran this Control Panel add-on: C:\T\x.cpl (not signed)`},
		{Hosted{Kind: "file", Path: `C:\T\a.hta`, Via: "url.dll,FileProtocolHandler", Signature: unsigned}, `Was told to open: C:\T\a.hta, through url.dll,FileProtocolHandler (not signed)`},
		{Hosted{Kind: "script", Path: `C:\T\run.vbs`, Signature: unsigned}, `Ran this script: C:\T\run.vbs (not signed)`},
		{Hosted{Kind: "code", Code: `IEX (iwr x)`}, `Ran code written into its command line: IEX (iwr x)`},
		{Hosted{Kind: "code", Code: `;alert(1)`, Via: "mshtml.dll,RunHTMLApplication"}, `Ran code written into its command line: ;alert(1) (through mshtml.dll,RunHTMLApplication)`},
		{Hosted{Kind: "url", Path: `https://evil.example/x.sct`, Via: "scrobj.dll"}, `Was told to run what's at: https://evil.example/x.sct, through scrobj.dll (on the internet: ABA didn't fetch it)`},
		{Hosted{Kind: "com", CLSID: "{1}"}, `Ran the COM object {1} (ABA couldn't tell which DLL that is)`},
		{Hosted{Kind: "com", CLSID: "{1}", Path: `C:\T\com.dll`, Signature: unsigned}, `Ran the COM object {1}: C:\T\com.dll (not signed)`},
	} {
		if got := c.h.Line(nil); got != c.want {
			t.Errorf("Line(%+v)\n got %s\nwant %s", c.h, got, c.want)
		}
	}
	// show is applied to what came from the command line
	h := Hosted{Kind: "dll", Path: "C:\\T\\\u202efoo.dll", Entry: "S\u200b"}
	got := h.Line(func(s string) string {
		return strings.NewReplacer("\u202e", "‹U+202E›", "\u200b", "‹U+200B›").Replace(s)
	})
	if strings.ContainsAny(got, "\u202e\u200b") {
		t.Errorf("hidden characters left: %q", got)
	}
}

func TestStartChain(t *testing.T) {
	p := &Process{Parents: []procinfo.Parent{{PID: 812, Image: `C:\Program Files\AV\avscanner.exe`}, {PID: 4, Image: `C:\Windows\explorer.exe`}}}
	if got, want := StartChain(p, "rundll32.exe"), "explorer.exe → avscanner.exe (pid 812) → rundll32.exe"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	p.Parents = append(p.Parents, procinfo.Parent{PID: 3, Exited: true})
	if got, want := StartChain(p, "x.exe"), "a program that has ended (pid 3) → explorer.exe → avscanner.exe (pid 812) → x.exe"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if StartChain(&Process{}, "x") != "" {
		t.Error("no parents: no chain")
	}
}

func TestSecurityLines(t *testing.T) {
	ms := provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"}
	p := &Process{Signature: ms, Parents: []procinfo.Parent{{PID: 5, Image: `C:\x\avscan.exe`, Signer: "AO Kaspersky Lab"}, {PID: 4, Image: `C:\Windows\explorer.exe`, Signer: "Microsoft Windows"}}}
	l := SecurityLines(p)
	if len(l) != 1 || !strings.HasPrefix(l[0], "Started by avscan.exe, which is signed by AO Kaspersky Lab (Kaspersky, a security company).") || !strings.Contains(l[0], "you decide") {
		t.Fatalf("lines = %q", l)
	}
	// A signer name that only says it: an unsigned file, or no parent signer.
	p = &Process{Signature: provenance.Result{Signed: true, Signer: "ESET, spol. s r.o."}, Hosted: &Hosted{Kind: "dll", Signature: &provenance.Result{Signer: "ESET"}}}
	if l := SecurityLines(p); len(l) != 0 {
		t.Fatalf("an invalid signature counted: %q", l)
	}
	// The DLL it ran and the program itself: the second part said once.
	p = &Process{Signature: provenance.Result{Valid: true, Signer: "Bitdefender SRL"}, Hosted: &Hosted{Kind: "dll", Signature: &provenance.Result{Valid: true, Signer: "Malwarebytes Inc"}}}
	l = SecurityLines(p)
	if len(l) != 2 || strings.Contains(l[0], "you decide") || !strings.Contains(l[1], "you decide") || !strings.Contains(l[1], "The DLL it ran") {
		t.Fatalf("lines = %q", l)
	}
	if SecurityLines(&Process{Signature: ms}) != nil {
		t.Error("Microsoft isn't said to be a security company here")
	}
}
