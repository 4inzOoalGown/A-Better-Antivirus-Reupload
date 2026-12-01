package install

import (
	"testing"
)

// Uninstalling said "Taking NetShield out: it wasn't on" when NetShield was
// on (0.11 release test): the service takes NetShield out as it stops, so
// the step after it found nothing to remove. Whether it was on is read
// before the service stops.
func TestUninstallSaysNetShieldWasOnAfterTheServiceTookItOut(t *testing.T) {
	defer func(s func() error, on func() bool, out func() (bool, error)) {
		stopService, netShieldOn, takeNetShieldOut = s, on, out
	}(stopService, netShieldOn, takeNetShieldOut)

	for _, c := range []struct {
		name           string
		on, engaged    bool // in the settings; the DNS setting in place
		stopTakesItOut bool
		want           string
	}{
		{"on: the service took it out as it stopped", true, true, true, "name lookups go straight to your DNS servers again"},
		{"on: still in place after the service", true, true, false, "name lookups go straight to your DNS servers again"},
		{"off", false, false, true, "it wasn't on"},
		{"off, but left in place", false, true, false, "name lookups go straight to your DNS servers again"},
	} {
		t.Run(c.name, func(t *testing.T) {
			engaged, stopped := c.engaged, false
			stopService = func() error {
				stopped = true
				if c.stopTakesItOut {
					engaged = false
				}
				return nil
			}
			netShieldOn = func() bool { return c.on }
			takeNetShieldOut = func() (bool, error) {
				if !stopped {
					t.Fatal("NetShield taken out before the service stopped")
				}
				was := engaged
				engaged = false
				return was, nil
			}
			got := ""
			for _, st := range UninstallSteps(false) {
				switch st.Name {
				case "Stopping and removing the service":
					if _, err := st.Run(); err != nil {
						t.Fatal(err)
					}
				case "Taking NetShield out":
					w, err := st.Run()
					if err != nil {
						t.Fatal(err)
					}
					got = w
				}
			}
			if got != c.want {
				t.Errorf("Taking NetShield out: %q, want %q", got, c.want)
			}
		})
	}
}
