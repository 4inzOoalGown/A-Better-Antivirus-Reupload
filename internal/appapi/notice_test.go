package appapi

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// An alert with no program is ABA telling you something about itself
// (ransomware undo switched off, file auditing off, a decoy retired, restore
// copies gone): the app calls it a notice, never a catch. Turning undo off
// in the app showed "Caught." and "ABA caught A program." (0.11 release
// test). A miner or clipper the trap saw without telling which program it
// was is still a catch.
func TestNoticeIsAnAlertWithoutAProgram(t *testing.T) {
	prot := protectedSource()
	sys := func(kind string, tier config.Tier, title string) *alerts.Alert {
		return &alerts.Alert{ID: "20261128-100200-0001", Time: now, Kind: kind, Tier: tier, Status: "open", Title: title, Summary: title}
	}
	for _, c := range []struct {
		name   string
		a      *alerts.Alert
		notice bool
	}{
		{"undo off", undoOff(), true},
		{"auditing off", sys(alerts.KindAuditDisabled, config.TierWarn, "File auditing was switched off"), true},
		{"decoy retired", sys(alerts.KindDecoyRetired, config.TierWarn, "Retired decoy: Exodus wallet"), true},
		{"copies gone", sys(alerts.KindTamper, config.TierInfo, "Windows removed 2 of ABA's restore copies"), true},
		{"copies deleted", sys(alerts.KindTamper, config.TierCritical, "Something deleted ABA's restore copies"), true},
		{"bait put back", sys(alerts.KindBaitMissing, config.TierWarn, "A bait was moved: Passwords file"), true},
		{"miner, program gone", sys(alerts.KindMiner, config.TierCritical, "A crypto miner is running on this PC"), false},
		{"clipper, program unknown", sys(alerts.KindClipper, config.TierCritical, "A clipper is running on this PC"), false},
		{"stealer", nitroGen(alerts.SentSome), false},
		{"miner", miner(), false},
		{"test", testCatch(), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Notice(c.a); got != c.notice {
				t.Errorf("Notice = %v, want %v", got, c.notice)
			}
			if got := prot.Alert(c.a).Notice; got != c.notice {
				t.Errorf("Alert.Notice = %v, want %v", got, c.notice)
			}
			if got := prot.row(c.a).Notice; got != c.notice {
				t.Errorf("AlertRow.Notice = %v, want %v", got, c.notice)
			}
		})
	}
}
