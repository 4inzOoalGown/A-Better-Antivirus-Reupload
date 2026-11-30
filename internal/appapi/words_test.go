package appapi

import "testing"

// The fixtures in testdata are Windows' words ("PC"), on every system.
func init() { machineWord = "PC" }

func TestMachineWord(t *testing.T) {
	defer func(old string) { machineWord = old }(machineWord)
	machineWord = "Mac"
	if got := onThisMachine("Also takes the whole PC offline."); got != "Also takes the whole Mac offline." {
		t.Errorf("got %q", got)
	}
}
