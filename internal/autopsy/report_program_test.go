package autopsy

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A caught host program: the report says what it ran (with its own
// fingerprint, signature and download mark), what else it had loaded, the
// whole chain that started it, and when a security company signed any of it.
func TestProgramLinesHostProgram(t *testing.T) {
	dll := `C:\Users\bob\AppData\Local\Temp\` + "\u202e" + `lld.exe`
	a := &alerts.Alert{Process: &alerts.Process{PID: 4242, Image: `C:\Windows\System32\rundll32.exe`,
		Signature:   provenance.Result{Signed: true, Valid: true, Signer: "Microsoft Windows"},
		CommandLine: `rundll32.exe "` + dll + `",Start`,
		Hosted: &alerts.Hosted{Kind: "dll", Path: dll, Entry: "Start", SHA256: "abcd", Signature: &provenance.Result{},
			Origin: &origin.Origin{File: dll, URL: "https://evil.example/x.zip"}},
		Parents: []procinfo.Parent{{PID: 812, Image: `C:\Program Files\AV\avscanner.exe`, Signer: "ESET, spol. s r.o."}, {PID: 4, Image: `C:\Windows\explorer.exe`}},
		Modules: []alerts.Module{{Path: `C:\Users\bob\AppData\Local\Temp\zlib1.dll`, SHA256: "ef01"},
			{Path: `C:\Program Files\AV\hook.dll`, Signature: provenance.Result{Signed: true, Valid: true, Signer: "ESET, spol. s r.o."}}},
		ModulesMore: 3,
	}}
	got := strings.Join(programLines(a), "\n")
	for _, want := range []string{
		"Ran this DLL: C:\\Users\\bob\\AppData\\Local\\Temp\\\"‹U+202E›lld.exe\", function Start (not signed)",
		"DLL fingerprint (SHA-256): abcd",
		"DLL downloaded from: https://evil.example/x.zip",
		"Started by: explorer.exe → avscanner.exe (pid 812) → ",
		"Started by avscanner.exe, which is signed by ESET, spol. s r.o. (ESET, a security company).",
		"Other add-ons (DLLs) it had loaded, not Windows' own:",
		`  C:\Users\bob\AppData\Local\Temp\zlib1.dll  not signed  SHA-256 ef01`,
		`  C:\Program Files\AV\hook.dll  signed by ESET, spol. s r.o.`,
		"  …and 3 more not listed",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "\u202e") {
		t.Error("a hidden character was left in")
	}
	// One parent: as before.
	a.Process.Parents = a.Process.Parents[:1]
	if got := strings.Join(programLines(a), "\n"); !strings.Contains(got, "Started by: avscanner.exe (pid 812)") {
		t.Errorf("one parent:\n%s", got)
	}
}

// The shareable record and the checklist point at what a host program ran.
func TestHostProgramIOCAndChecklist(t *testing.T) {
	a := &alerts.Alert{Kind: alerts.KindRead, Tier: "critical", Process: &alerts.Process{Image: `C:\Windows\System32\rundll32.exe`, SHA256: "aaaa",
		Signature: provenance.Result{Valid: true, Signer: "Microsoft Windows"},
		Hosted:    &alerts.Hosted{Kind: "dll", Path: `C:\Users\bob\Downloads\x\helper.dll`, SHA256: "bbbb", Signature: &provenance.Result{}}}}
	ioc := MakeIOC(a, `C:\Users\bob`)
	if ioc.Payload == nil || ioc.Payload.SHA256 != "bbbb" || ioc.Payload.Path != `~\Downloads\x\helper.dll` || ioc.File.SHA256 != "aaaa" {
		t.Fatalf("ioc = %+v / %+v", ioc.File, ioc.Payload)
	}
	steps := alerts.Checklist(a)
	if last := steps[len(steps)-1]; !strings.Contains(last, "Look the DLL it ran up on VirusTotal") || !strings.HasSuffix(last, "/bbbb") {
		t.Errorf("last step = %q", last)
	}
	a.Process.Hosted.Bait = "desktop-passwords" // never looked at: no lookup either
	if ioc := MakeIOC(a, ""); ioc.Payload != nil {
		t.Error("a bait was shared as the payload")
	}
}
