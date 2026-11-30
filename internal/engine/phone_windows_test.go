package engine

import (
	"fmt"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Where Microsoft's Copilot app runs from: a Store (MSIX) package in
// Program Files\WindowsApps, with its web pages in Edge's WebView2 runtime.
const (
	copilotExe = `C:\Program Files\WindowsApps\Microsoft.Copilot_1.25112.74.0_x64__8wekyb3d8bbwe\Copilot.exe`
	webview2   = `C:\Program Files (x86)\Microsoft\EdgeWebView\Application\142.0.3595.53\msedgewebview2.exe`
)

// The owner's PC: Copilot read the password list on the Desktop (it sees the
// file in your folders, and in Recent files) after every start. The PC rightly
// said nothing; the phone, set to "Everything", got an alert each time. A
// genuine, installed Microsoft app reading one bait is noted quietly: in the
// history, and nowhere else, whatever the phone is set to.
func TestCopilotReadingTheDesktopBaitIsQuietOnPCAndPhone(t *testing.T) {
	for _, img := range []string{copilotExe, webview2} {
		for _, min := range config.Tiers {
			e, f := setup("balanced")
			e.cfg.PhoneMinTier = min
			signed(f, img, "Microsoft Corporation")
			for i := uint32(0); i < 3; i++ { // three starts of the app
				pid := 5000 + i*10
				f.images[pid] = img
				e.HandleAccess(ev(pid, img, desktopBait, 1))
			}
			if len(f.saved) != 3 {
				t.Fatalf("%s, phone %s: %d alerts saved, want 3 (in the history)", img, min, len(f.saved))
			}
			for _, a := range f.saved {
				if a.Tier != config.TierInfo || a.Status != alerts.StatusNoted || len(a.Actions) != 0 {
					t.Fatalf("%s, phone %s: %+v", img, min, a)
				}
			}
			if len(f.desktop) != 0 || len(f.phone) != 0 {
				t.Fatalf("%s, phone %s: popups %v, phone %v", img, min, f.desktop, f.phone)
			}
		}
	}
}

// Quiet is for one bait read by something that looks legitimate, nothing
// more. Copilot (or anything inside it) going through several apps' data, or
// reading through a trick, is critical, and reaches the phone at any setting.
func TestCopilotDoingMoreThanThatReachesThePhone(t *testing.T) {
	for _, min := range config.Tiers {
		// A sweep: the password list, Discord, Chrome's logins.
		e, f := setup("balanced")
		e.cfg.PhoneMinTier = min
		signed(f, copilotExe, "Microsoft Corporation")
		f.images[5000] = copilotExe
		for _, b := range []string{desktopBait, discordBait, chromeBait} {
			e.HandleAccess(ev(5000, copilotExe, b, 1))
		}
		var sweep *alerts.Alert
		for _, a := range f.saved {
			if a.Tier == config.TierCritical {
				sweep = a
			}
		}
		if sweep == nil || !contains(f.desktop, sweep.ID) || !contains(f.phone, sweep.ID) {
			t.Fatalf("phone %s: sweep %+v, popups %v, phone %v", min, sweep, f.desktop, f.phone)
		}

		// A hard link: a trick to read unseen.
		e, f = setup("balanced")
		e.cfg.PhoneMinTier = min
		signed(f, copilotExe, "Microsoft Corporation")
		f.images[5000] = copilotExe
		x := ev(5000, copilotExe, desktopBait, 1)
		x.Alias = `C:\Users\bob\AppData\Local\Temp\cache.dat`
		e.HandleAccess(x)
		a := only(f)
		if a == nil || a.Tier != config.TierCritical || len(f.desktop) != 1 || len(f.phone) != 1 {
			t.Fatalf("phone %s: hard link %+v, popups %v, phone %v", min, a, f.desktop, f.phone)
		}
	}
}

// The rule, for every reader tier, phone setting, and first read or repeat:
// the phone gets an alert exactly when the PC tells you about it (a popup,
// the app, a notification) and it's at or above the phone's tier. Nothing the
// PC keeps quiet about (noted quietly, a repeat within 12 hours) reaches the
// phone; nothing the PC tells you about from the phone's tier on is missing
// there.
func TestPhoneGetsWhatThePCShowsFromItsTier(t *testing.T) {
	readers := []struct {
		name, image, signer string
		want                config.Tier
	}{
		{"Copilot", copilotExe, "Microsoft Corporation", config.TierInfo},
		{"signed app in your folders", `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\Code.exe`, "Microsoft Corporation", config.TierWarn},
		{"unsigned in Program Files", `C:\Program Files\Tool\tool.exe`, "", config.TierWarn},
		{"stealer", `C:\Users\bob\AppData\Local\Temp\x\stealer.exe`, "", config.TierCritical},
	}
	for _, preset := range []string{"alert", "balanced", "strict"} {
		for _, r := range readers {
			for _, min := range config.Tiers {
				name := fmt.Sprintf("%s/%s/phone %s", preset, r.name, min)
				e, f := setup(preset)
				e.cfg.PhoneMinTier = min
				e.cfg.LearningUntil = time.Time{}
				if r.signer != "" {
					signed(f, r.image, r.signer)
				}
				// The same program started three times, reading the same
				// bait: the first time, then repeats.
				for i := uint32(0); i < 3; i++ {
					pid := 7000 + i*10
					f.images[pid] = r.image
					e.HandleAccess(ev(pid, r.image, desktopBait, 1))
				}
				// And alerts that aren't about a reader.
				e.SystemAlert(alerts.KindTamper, config.TierWarn, "warn system alert", "x", nil)
				e.SystemAlert(alerts.KindTamper, config.TierCritical, "critical system alert", "x", nil)

				for _, a := range f.saved {
					if a.Process != nil && a.Tier != r.want {
						t.Fatalf("%s: tier %s, want %s (%v)", name, a.Tier, r.want, a.Verdict.Reasons)
					}
				}
				for _, id := range f.phone {
					if !contains(f.desktop, id) {
						t.Errorf("%s: alert %s went to the phone but not to the PC", name, id)
					}
				}
				for _, id := range f.desktop {
					a := f.saved[id]
					if want := PhoneToo(a, min); contains(f.phone, id) != want {
						t.Errorf("%s: alert %s (%s) on the PC, phone sent %v, want %v", name, id, a.Tier, !want, want)
					}
				}
				shown := 0
				for _, a := range f.saved {
					if a.Process != nil && contains(f.desktop, a.ID) {
						shown++
					}
				}
				switch {
				case r.want == config.TierInfo && shown != 0:
					t.Errorf("%s: a legitimate-looking read was shown %d times", name, shown)
				case r.want == config.TierWarn && shown != 1:
					// (Unless the response froze it: then each is its own case.)
					if !f.saved[f.desktop[0]].Did(config.ActionFreeze) {
						t.Errorf("%s: a suspicious read was shown %d times, want once (then 12 hours' quiet)", name, shown)
					}
				case r.want == config.TierCritical && shown != 3:
					t.Errorf("%s: a critical read was shown %d times, want every time", name, shown)
				}
			}
		}
	}
}

func TestPhoneToo(t *testing.T) {
	for _, c := range []struct {
		tier, min  config.Tier
		test, want bool
	}{
		{config.TierInfo, config.TierInfo, false, true},
		{config.TierInfo, config.TierWarn, false, false},
		{config.TierWarn, config.TierWarn, false, true},
		{config.TierWarn, config.TierCritical, false, false},
		{config.TierCritical, config.TierCritical, false, true},
		{config.TierWarn, "", false, true}, // unset: suspicious and critical
		{config.TierInfo, "", false, false},
		{config.TierCritical, config.TierCritical, true, true},
		{config.TierInfo, config.TierCritical, true, true}, // a test always goes
	} {
		if got := PhoneToo(&alerts.Alert{Tier: c.tier, Test: c.test}, c.min); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
