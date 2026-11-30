package alerts

// The caught program's details in words, the same everywhere they're shown
// (the report, the popup, `aba alerts show`, the app): what a host program
// was told to run, what it had loaded, what started it.

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Label is what the host program did with h, in a few words ("Ran this DLL").
func (h *Hosted) Label() string {
	switch h.Kind {
	case "dll":
		return "Ran this DLL"
	case "cpl":
		return "Ran this Control Panel add-on"
	case "script":
		return "Ran this script"
	case "file":
		return "Was told to open"
	case "code":
		return "Ran code written into its command line"
	case "url":
		return "Was told to run what's at"
	case "com":
		return "Ran the COM object " + h.CLSID
	}
	return "Ran"
}

// Noun is what h is, in a word ("DLL", "script").
func (h *Hosted) Noun() string {
	switch h.Kind {
	case "dll", "cpl", "com":
		return "DLL"
	case "script":
		return "Script"
	}
	return "File"
}

// Note says why ABA didn't look at h's file, or what it is ("" when it
// looked at it).
func (h *Hosted) Note() string {
	switch {
	case h.Kind == "url":
		return "on the internet: ABA didn't fetch it"
	case h.Kind == "code":
		return ""
	case h.Kind == "com" && h.Path == "":
		return "ABA couldn't tell which DLL that is"
	case h.Remote:
		return "on another computer (or not a plain file): ABA didn't look at it"
	case h.Missing:
		return "it isn't there now: deleted since, or not a file at all"
	case h.Bait != "":
		return "that's one of ABA's baits"
	}
	return ""
}

// Line is h in one line: "Ran this DLL: C:\…\foo.dll, function Start (not
// signed)". show makes a path safe to show (hidden characters visible);
// nil shows it as it is.
func (h *Hosted) Line(show func(string) string) string {
	if show == nil {
		show = func(s string) string { return s }
	}
	l := h.Label()
	switch {
	case h.Kind == "code":
		if h.Code != "" {
			l += ": " + show(h.Code)
		}
		if h.Via != "" {
			l += " (through " + h.Via + ")"
		}
		return l
	case h.Path != "":
		l += ": " + show(h.Path)
	}
	if h.Entry != "" {
		l += ", function " + show(h.Entry)
	}
	if h.Via != "" && h.Kind != "cpl" {
		l += ", through " + h.Via
	}
	if n := h.Note(); n != "" {
		return l + " (" + n + ")"
	}
	if w := SignatureWord(h.Signature); w != "" {
		l += " (" + w + ")"
	}
	return l
}

// SignatureWord is a file's signature in a few words ("not signed",
// "signed by Contoso Ltd"); "" when it wasn't checked.
func SignatureWord(sig *provenance.Result) string {
	switch {
	case sig == nil:
		return ""
	case sig.Valid:
		return "signed by " + sig.Signer
	case sig.Signed:
		return "its signature doesn't check out"
	}
	return "not signed"
}

// ModuleLine is one loaded add-on in a line: its file and who signed it.
func ModuleLine(m Module, show func(string) string) string {
	if show == nil {
		show = func(s string) string { return s }
	}
	return show(m.Path) + " (" + SignatureWord(&m.Signature) + ")"
}

// StartChain is what started p, oldest first and ending with p itself
// ("explorer.exe → avscanner.exe (pid 812) → rundll32.exe"): self is p's
// name. A program that has ended since is named by its pid.
func StartChain(p *Process, self string) string {
	if p == nil || len(p.Parents) == 0 {
		return ""
	}
	parts := make([]string, 0, len(p.Parents)+1)
	for i := len(p.Parents) - 1; i >= 0; i-- {
		par := p.Parents[i]
		var s string
		switch {
		case par.Exited || par.Image == "":
			s = fmt.Sprintf("a program that has ended (pid %d)", par.PID)
		case i == 0:
			s = fmt.Sprintf("%s (pid %d)", baseName(par.Image), par.PID)
		default:
			s = baseName(par.Image)
		}
		parts = append(parts, s)
	}
	return strings.Join(append(parts, self), " → ")
}

// SecurityLines say plainly when a security company (an antivirus maker)
// vouches for the caught program, what it ran, or a program that started
// it: security programs sometimes open files this way while they scan
// them. It's for the person to judge: ABA trusts nothing for it.
func SecurityLines(p *Process) []string {
	if p == nil {
		return nil
	}
	var out []string
	const judge = " Security programs sometimes open files like this while they scan them. But a signed program can also be made to run someone else's code, so ABA didn't let it go for that: you decide."
	if v := classify.SecurityVendor(p.Signature); v != "" {
		out = append(out, "This program is signed by "+p.Signature.Signer+" ("+v+", a security company)."+judge)
	}
	if h := p.Hosted; h != nil && h.Signature != nil && h.Bait == "" {
		if v := classify.SecurityVendor(*h.Signature); v != "" {
			n := h.Noun()
			if n != "DLL" {
				n = strings.ToLower(n)
			}
			out = append(out, "The "+n+" it ran is signed by "+h.Signature.Signer+" ("+v+", a security company)."+judge)
		}
	}
	for _, par := range p.Parents {
		if par.Exited || par.Signer == "" {
			continue
		}
		if v := classify.SecurityVendor(provenance.Result{Valid: true, Signer: par.Signer}); v != "" {
			out = append(out, "Started by "+baseName(par.Image)+", which is signed by "+par.Signer+" ("+v+", a security company)."+judge)
			break
		}
	}
	if len(out) > 1 {
		// Say the second part once.
		for i := range out[:len(out)-1] {
			out[i] = strings.TrimSuffix(out[i], judge)
		}
	}
	return out
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return filepath.Base(p)
}
