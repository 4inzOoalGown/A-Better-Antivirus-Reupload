package safefile

import (
	"testing"
	"time"
)

func TestWords(t *testing.T) {
	for p, want := range map[string]string{
		`\\server\share\x.dll`: SkipRemote, `\\?\UNC\server\share\x.dll`: SkipRemote, `\Device\Mup\server\x.dll`: SkipRemote,
		`\\evil@SSL\DavWWWRoot\x.dll`: SkipRemote,
		`\\.\pipe\x`:                  SkipNoDrive, `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\x.dll`: SkipNoDrive,
		`\Device\CdRom0\x.dll`: SkipNoDrive, `\Device\HarddiskVolume9\x.dll`: SkipNoDrive,
	} {
		if got := NotLocalWord(p); got != want {
			t.Errorf("NotLocalWord(%q) = %q, want %q", p, got, want)
		}
	}
	for tag, want := range map[uint32]bool{0x9000001A: true, 0x9000101A: true, 0x9000F01A: true, 0xA000000C: false, 0xA0000003: false, 0: false} {
		if cloudTag(tag) != want {
			t.Errorf("cloudTag(%#x) = %v", tag, !want)
		}
	}
}

// Calls given up on are capped: past MaxInFlight, a new one is refused at
// once instead of piling up threads.
func TestBoundedCap(t *testing.T) {
	stuck := make(chan struct{})
	for i := 0; i < MaxInFlight; i++ {
		if _, ok := Bounded(time.Millisecond, func() int { <-stuck; return 1 }); ok {
			t.Fatal("a stuck call came back")
		}
	}
	start := time.Now()
	if _, ok := Bounded(time.Second, func() int { return 1 }); ok {
		t.Fatal("past the cap, a call ran")
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("past the cap, a call waited")
	}
	close(stuck)
	for i := 0; i < 100 && inFlight.Load() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if v, ok := Bounded(time.Second, func() int { return 7 }); !ok || v != 7 {
		t.Fatal("after the stuck calls ended, a call didn't run")
	}
}
