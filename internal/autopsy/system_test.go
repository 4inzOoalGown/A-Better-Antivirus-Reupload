package autopsy

import (
	"os"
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
