package autopsy

import (
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// SystemHooks are the autopsy's hooks into this operating system, without
// the flight recorder (which only the service has).
func SystemHooks(memoryImage bool) Hooks {
	return Hooks{
		StartedAt:   procinfo.StartedAt,
		OpenFiles:   procinfo.OpenFiles,
		ReadMemory:  procinfo.ReadMemory,
		WorkingDir:  procinfo.WorkingDir,
		CodeFiles:   procinfo.CodeFiles,
		StagingDirs: DefaultStagingDirs,
		StartupDirs: StartupDirs,
		EvidenceDir: paths.EvidenceDir(),
		MemoryImage: memoryImage,
	}
}

// CaseFrom rebuilds an autopsy's Case from a saved alert (for an autopsy the
// CLI runs itself: `aba autopsy --now`, or `aba kill` saving the evidence).
func CaseFrom(a *alerts.Alert, cfg *config.Config, st *config.State) (Case, error) {
	if a.Process == nil || a.Process.PID == 0 {
		return Case{}, errors.New("this alert isn't about a program")
	}
	// Only the CLI rebuilds a case (the service has its own): it must never
	// open a bait (see Case.NoBaitReads).
	c := Case{AlertID: a.ID, Test: a.Test, PID: a.Process.PID, Image: a.Process.Image, Tree: a.Process.TreePIDs, Conns: a.Process.Connections,
		BaitFiles: map[string]string{}, Blocked: a.Did(config.ActionBlockProgram), NoBaitReads: true}
	if len(a.Baits) > 0 {
		c.BaitAt = a.Baits[0].Time
	}
	if c.BaitAt.IsZero() {
		c.BaitAt = a.Time
	}
	for _, r := range a.Verdict.Reasons {
		if w, ok := strings.CutPrefix(r, "the address it swapped in (the attacker's): "); ok {
			c.Wallet = w
		}
	}
	planted := map[string]bool{}
	if a.Verdict.KeepRunning {
		// The browser you're using is never looked into: what's frozen for
		// such an alert is the program that put its code in, and that's
		// what this autopsy is about.
		c.PID, c.Image, c.Tree, c.Conns, c.Blocked = 0, "", nil, nil, false
		if len(a.Baits) > 0 {
			c.Hijacked = a.Baits[0].ID
		}
		c.HijackedName = alerts.BrowserName(a.ExeName())
	}
	// For the browser you're using, the program the autopsy is about is the
	// first one named as having put its code in (a copy of the browser, not
	// the program that started that copy, which is frozen with it).
	want := uint32(0)
	if a.Verdict.KeepRunning {
		if inj := alerts.InjectorNames(a); len(inj) > 0 {
			if i := strings.LastIndex(inj[0], "(pid "); i >= 0 {
				if n, err := strconv.Atoi(strings.TrimSuffix(inj[0][i+5:], ")")); err == nil {
					want = uint32(n)
				}
			}
		}
	}
	if st != nil {
		for _, f := range st.Frozen {
			if f.AlertID == a.ID && procinfo.Alive(f.PID, f.CreateTime) {
				c.Frozen = append(c.Frozen, f.PID)
				if c.PID == 0 || f.PID == want {
					c.PID, c.Image = f.PID, f.Image
				}
			}
		}
		for _, b := range st.Blocked {
			c.Blocked = c.Blocked || (a.Verdict.KeepRunning && b.AlertID == a.ID && strings.EqualFold(b.Path, c.Image))
		}
		for id, bs := range st.Baits {
			if bs.Status != "retired" {
				planted[id] = true
			}
			for _, f := range bs.Files {
				c.BaitFiles[f.Path] = bs.Name
			}
		}
	}
	if c.PID == 0 {
		return Case{}, errors.New("nothing frozen for this alert is left to look into")
	}
	if cfg != nil {
		c.User = cfg.User
		c.Stores = baits.RealStores(cfg.User, planted)
	}
	return c, nil
}

// Wait waits (at most for d) for the service to finish the autopsy of the
// alert with the given ID, and returns the alert as it is then.
func Wait(id string, d time.Duration, load func(string) (*alerts.Alert, error)) (*alerts.Alert, error) {
	deadline := time.Now().Add(d)
	for {
		a, err := load(id)
		if err != nil {
			return nil, err
		}
		if (a.Autopsy != nil && !a.Autopsy.Finished.IsZero()) || time.Now().After(deadline) {
			return a, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
}
