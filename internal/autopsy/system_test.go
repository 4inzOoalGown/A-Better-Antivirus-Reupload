package autopsy

import (
	"os"
	"strconv"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// Only the CLI rebuilds a case (`aba autopsy --now`, `aba kill`): it never
// opens a bait. For the browser you're using, the case is about the program
// frozen for putting its code in, never the browser.
func TestCaseFromIsTheCLIs(t *testing.T) {
	c, err := CaseFrom(&alerts.Alert{ID: "x", Process: &alerts.Process{PID: 42, Image: `C:\x\ghost.exe`}}, nil, nil)
	if err != nil || !c.NoBaitReads || c.PID != 42 {
		t.Fatalf("case %+v, %v", c, err)
	}
	keep := &alerts.Alert{ID: "k", Verdict: classify.Verdict{KeepRunning: true, Host: true},
		Process: &alerts.Process{PID: 7, Image: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		Baits:   []alerts.BaitHit{{ID: "chrome-profile"}}}
	if _, err := CaseFrom(keep, nil, config.NewState()); err == nil {
		t.Fatal("nothing frozen: no case (never the browser)")
	}
	me := uint32(os.Getpid())
	ct, err := procinfo.CreateTime(me)
	if err != nil {
		t.Skip("no creation time here:", err)
	}
	st := config.NewState()
	st.Frozen = []config.FrozenProcess{{PID: me, CreateTime: ct, Image: `C:\Users\bob\Downloads\ghost.exe`, AlertID: "k"}}
	c, err = CaseFrom(keep, nil, st)
	if err != nil || c.PID != me || c.Image != `C:\Users\bob\Downloads\ghost.exe` || c.Hijacked != "chrome-profile" || c.HijackedName != "Chrome" || !c.NoBaitReads {
		t.Fatalf("case %+v, %v", c, err)
	}
}

// The program put its code in through a copy of the browser it started: the
// CLI's autopsy is about that copy (named first), not its starter, though
// the starter is on the frozen list first.
func TestCaseFromPicksTheInjector(t *testing.T) {
	me := uint32(os.Getpid())
	ct, err := procinfo.CreateTime(me)
	if err != nil {
		t.Skip("no creation time here:", err)
	}
	parent := uint32(os.Getppid())
	pct, err := procinfo.CreateTime(parent)
	if err != nil {
		t.Skip("no parent creation time here:", err)
	}
	keep := &alerts.Alert{ID: "k", Verdict: classify.Verdict{KeepRunning: true, Host: true},
		Process: &alerts.Process{PID: 7, Image: `C:\Program Files\Google\Chrome\Application\chrome.exe`},
		Actions: []alerts.ActionResult{{Action: config.ActionFreeze, OK: true, Detail: config.InjectorFrozen + "chrome.exe (pid " + strconv.Itoa(int(me)) + "); " + config.InjectorStarters + "ghost.exe (pid 1); 2 process(es) frozen, the Chrome itself keeps running"}}}
	st := config.NewState()
	st.Frozen = []config.FrozenProcess{{PID: parent, CreateTime: pct, Image: `C:\x\ghost.exe`, AlertID: "k"}, {PID: me, CreateTime: ct, Image: `C:\copy\chrome.exe`, AlertID: "k"}}
	c, err := CaseFrom(keep, nil, st)
	if err != nil || c.PID != me || c.Image != `C:\copy\chrome.exe` || len(c.Frozen) != 2 {
		t.Fatalf("case %+v, %v", c, err)
	}
}
