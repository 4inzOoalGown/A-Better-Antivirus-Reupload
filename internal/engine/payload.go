package engine

import (
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/autopsy"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	// maxPayload: a file bigger than this isn't fingerprinted (no DLL or
	// script is; hashing one would hold the alert up).
	maxPayload = 256 << 20
	// What listing a caught program's add-ons may cost, at most (it runs
	// after the alert is out, while the program is frozen).
	loadedBudget = 5 * time.Second
	maxChecks    = 64
)

// payload fills in what ABA keeps about a host program's payload file, as
// it does for the program itself: its fingerprint, who signed it, where it
// was downloaded from. Not for one of ABA's baits (named, never opened),
// something on another computer or a file too big to be a DLL or script.
func (e *Engine) payload(h *alerts.Hosted) {
	if h == nil || h.Path == "" || h.Remote || h.Missing || h.Kind == hosted.KindURL || h.Kind == hosted.KindCode {
		return
	}
	if id, ok := e.IsBait(h.Path); ok {
		h.Bait = id
		return
	}
	if fi, err := os.Lstat(h.Path); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxPayload {
		return
	}
	h.SHA256 = e.Ops.Hash(h.Path)
	sig := e.Ops.Verify(h.Path)
	h.Signature = &sig
	h.Origin = origin.Find(h.Path)
}

// loaded adds to a's program what it had loaded (the add-ons that aren't
// the system's own) and who vouches for the programs that started it. Only
// while it's frozen: then nothing can load or unload meanwhile. Reports
// whether it added anything.
func (e *Engine) loaded(a *alerts.Alert, c autopsy.Case) bool {
	if c.Test || !hasPID(c.Frozen, c.PID) {
		return false
	}
	e.mu.Lock()
	cls := e.classifier
	if a.Process == nil || cls == nil {
		e.mu.Unlock()
		return false
	}
	parents := append([]procinfo.Parent(nil), a.Process.Parents...)
	skip, own := "", ""
	if a.Process.Signature.Valid {
		own = a.Process.Signature.Signer
	}
	if h := a.Process.Hosted; h != nil && !h.Remote {
		skip = h.Path
	}
	e.mu.Unlock()

	deadline := time.Now().Add(loadedBudget)
	for i := range parents {
		if parents[i].Exited || parents[i].Image == "" || time.Now().After(deadline) {
			continue
		}
		if sig := e.Ops.Verify(parents[i].Image); sig.Valid {
			parents[i].Signer = sig.Signer
		}
	}
	mods, more := e.modules(cls, c.PID, c.Image, skip, own, deadline)

	// A new copy of the program's details, not a change to the one others
	// may have copied the alert with (see autopsy).
	e.mu.Lock()
	np := *a.Process
	np.Parents, np.Modules, np.ModulesMore = parents, mods, more
	a.Process = &np
	e.mu.Unlock()
	return true
}

// modules are the add-ons loaded in pid that aren't the system's own:
// outside Windows' own folders and not signed by Microsoft (or by own, the
// program's own maker: Chrome's own DLLs say nothing). Unsigned ones
// first, at most alerts.MaxModules; more counts the ones left out (or not
// looked at once the budget ran out). The program's own file and skip (the
// payload, listed on its own) aren't in it.
func (e *Engine) modules(cls *classify.Classifier, pid uint32, image, skip, own string, deadline time.Time) (list []alerts.Module, more int) {
	var unsigned, signed []alerts.Module
	checked := 0
	for _, f := range e.Ops.Modules(pid) {
		if f == "" || paths.Same(f, image) || (skip != "" && paths.Same(f, skip)) || cls.SystemModule(f) {
			continue
		}
		if checked >= maxChecks || time.Now().After(deadline) {
			more++
			continue
		}
		checked++
		sig := e.Ops.Verify(f)
		if classify.OSVendorSigned(sig) || (own != "" && sig.Valid && sig.Signer == own) {
			continue
		}
		m := alerts.Module{Path: f, Signature: sig}
		if fi, err := os.Lstat(f); err == nil && fi.Mode().IsRegular() && fi.Size() <= maxPayload {
			m.SHA256 = e.Ops.Hash(f)
		}
		if sig.Valid {
			signed = append(signed, m)
		} else {
			unsigned = append(unsigned, m)
		}
	}
	list = append(unsigned, signed...)
	if len(list) > alerts.MaxModules {
		more += len(list) - alerts.MaxModules
		list = list[:alerts.MaxModules]
	}
	return list, more
}
