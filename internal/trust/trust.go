// Package trust turns "it's mine" on an alert into an ignore rule that is as
// narrow as possible, so trusting your own app can't be reused by malware:
//
//   - it covers only the baits the app was seen reading (code injected into a
//     trusted app that goes after other baits still gets caught);
//   - a signed app is pinned to its folder and publisher;
//   - an unsigned one to that exact file (SHA-256), since anything can be
//     dropped at the same path later;
//   - a script host or runtime (python.exe, powershell.exe…) to the exact
//     command line: trusting one script must not trust every script.
//
// Some alerts can't be trusted permanently at all; "it's mine" then only
// undoes what ABA did, this once.
package trust

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Rule returns the ignore rule for trusting the program in alert a. When the
// program can't be trusted permanently, why says so (and rule is empty).
func Rule(a *alerts.Alert) (rule config.IgnoreRule, why string) {
	rule, why, _ = rules(a)
	return rule, why
}

// ForGood reports whether "It's mine" on a trusts its program from now on:
// a rule can be made now, or only its fingerprint is missing and it can be
// expected (FingerprintExpected). The popup and the app word "It's mine" by
// it, and `aba trust` (which they run) does what it says: see Once.
func ForGood(a *alerts.Alert) bool {
	_, why, needs := rules(a)
	return why == "" || (needs && FingerprintExpected(a.Process))
}

// FingerprintExpected reports whether the service will have p's
// fingerprint a moment after the alert: its file was read before the
// alert (its signature was checked, not skipped: not held, not behind a
// link, not on another computer, not too big).
func FingerprintExpected(p *alerts.Process) bool {
	return p != nil && p.SHA256 == "" && !p.TooBig && !p.Signature.Unknown && !strings.HasPrefix(p.Signature.Error, "not checked")
}

// rules is Rule; needsFingerprint: the only thing missing is the program's
// fingerprint.
func rules(a *alerts.Alert) (rule config.IgnoreRule, why string, needsFingerprint bool) {
	p := a.Process
	if p == nil || p.Image == "" {
		return rule, "ABA doesn't know which program it was", false
	}
	exe := filepath.Base(p.Image)
	swept := len(a.Verdict.Swept) > 0
	system := (&classify.Classifier{Env: classify.DefaultEnv()}).SystemBinary(p.Image)

	if a.Verdict.Evasion {
		return rule, exe + " used a trick meant to dodge detection; that's never trusted from an alert (for a backup or security tool that really works that way: `aba ignore add --allow-tricks`)", false
	}
	if a.Verdict.Host {
		// Trusting the browser for its fake profile would let every later
		// stealer that runs its code inside the same browser through.
		return rule, "a browser going through a fake profile it doesn't know means code is running inside it; that's never trusted from an alert, or the next stealer to run its code inside " + exe + " would be let through too", false
	}
	rule.Note = "trusted " + time.Now().Format("2006-01-02") + " from alert " + a.ID
	if swept {
		// It went through several apps' data. Trusting that means trusting it
		// with every bait (a backup tool): only for an ordinary program, or
		// where the system lets one exact command be trusted that way (a
		// scheduled tar or rsync of your home folder on Linux), in the folder
		// it ran in.
		if (system || classify.ScriptHost(exe)) && !classify.SweepTrustable(p.Image) {
			return config.IgnoreRule{}, exe + " went through several apps' data; that's never trusted for a " + platform.OSName() + " program or script host", false
		}
		if classify.SweepTrustable(p.Image) {
			if strings.TrimSpace(p.CommandLine) == "" || p.Dir == "" {
				return config.IgnoreRule{}, exe + " went through several apps' data, and ABA couldn't see the exact command and the folder it ran in, so trusting it would trust it with anything", false
			}
			rule.Dir = p.Dir
		}
	} else {
		for _, h := range a.Baits {
			if !containsFold(rule.Baits, h.ID) {
				rule.Baits = append(rule.Baits, h.ID)
			}
		}
	}

	if p.TooBig || p.Signature.Unchecked == provenance.UncheckedBig {
		// (Every run of it is judged without its signature: a rule by its
		// publisher or its fingerprint would never be checked against it.)
		return config.IgnoreRule{}, exe + " is too big for ABA to check before it runs (over 512 MB), so it can only be let go once", false
	}
	switch {
	case classify.ScriptHost(exe):
		if strings.TrimSpace(p.CommandLine) == "" {
			return config.IgnoreRule{}, exe + " runs scripts and ABA couldn't see which one, so trusting it would trust every script", false
		}
		rule.Path, rule.CommandLine = p.Image, p.CommandLine
		if p.Signature.Valid {
			rule.Signer = p.Signature.Signer
		}
	case p.Signature.Valid:
		rule.Path, rule.Signer = classify.GeneralizePath(p.Image), p.Signature.Signer
	default:
		// Its fingerprint as the service read it, the safe way, a moment
		// after the alert. Never read here: the popup and the app call
		// this, and the program's file is its own choice (it could hold
		// it, or pad it to gigabytes). None yet (or none at all): it can
		// be let go once, not trusted for good.
		hash := p.SHA256
		switch {
		case hash == "" && p.Signature.Unknown:
			// (Too slow to check before the alert.)
			return config.IgnoreRule{}, "ABA couldn't check " + exe + "'s signature or fingerprint it (" + strings.TrimPrefix(p.Signature.Error, "not checked: ") + ")", true
		case hash == "":
			return config.IgnoreRule{}, "ABA couldn't fingerprint " + exe + " (" + fingerprintWhy + ")", true
		}
		rule.Path, rule.SHA256 = p.Image, strings.ToLower(hash)
	}
	return rule, "", false
}

// OneClick reports whether the frozen-alert popup may trust the program
// permanently with one click: only signed programs. Unsigned ones and script
// hosts are unfrozen just this once from the popup (`aba trust` in a terminal
// still trusts them, pinned to the file or the command line).
func OneClick(a *alerts.Alert) bool {
	if _, why := Rule(a); why != "" {
		return false
	}
	return a.Process.Signature.Valid && !classify.ScriptHost(a.Process.Image)
}

// Describe explains in plain words what a rule covers.
func Describe(r config.IgnoreRule, names map[string]string) string {
	var parts []string
	switch {
	case r.CommandLine != "" && r.Dir != "":
		parts = append(parts, "only this exact command, run in "+r.Dir+": "+r.CommandLine)
	case r.CommandLine != "":
		parts = append(parts, "only this exact command: "+r.CommandLine)
	case r.SHA256 != "":
		parts = append(parts, "only this exact file (fingerprint "+short(r.SHA256)+"…)")
	case r.Signer != "":
		parts = append(parts, vouchedBy+r.Signer)
	}
	if len(r.Baits) == 0 {
		parts = append(parts, "all baits")
	} else {
		var bs []string
		for _, b := range r.Baits {
			if n := names[b]; n != "" {
				b = n
			}
			bs = append(bs, b)
		}
		parts = append(parts, "only for: "+strings.Join(bs, ", "))
	}
	if r.Tricks {
		parts = append(parts, "also when it reads in ways that look like evasion")
	}
	return strings.Join(parts, "; ")
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func containsFold(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
