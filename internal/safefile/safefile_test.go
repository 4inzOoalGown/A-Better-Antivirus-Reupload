package safefile

import "testing"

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
