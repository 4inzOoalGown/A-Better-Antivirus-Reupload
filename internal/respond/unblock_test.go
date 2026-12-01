package respond

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// After the program that put its code into the browser you're using was
// killed, giving the browser its internet back leaves that program's file
// cut off (it may come back from a Run key); other alerts' blocks stay.
func TestResumeAfterKillUnblocksOnlyTheBrowser(t *testing.T) {
	var undone []string
	was := unblockProgram
	unblockProgram = func(p string) error { undone = append(undone, p); return nil }
	defer func() { unblockProgram = was }()
	const chrome, ghost = `C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Users\bob\Downloads\ghost.exe`
	blocked := []config.BlockedProgram{{Path: chrome, AlertID: "a"}, {Path: ghost, AlertID: "a"}, {Path: `C:\x\other.exe`, AlertID: "b"}}
	left := unblockOnly(blocked, "a", `c:\program files\google\chrome\application\chrome.exe`, &Report{})
	if len(undone) != 1 || undone[0] != chrome {
		t.Fatalf("unblocked %v", undone)
	}
	if len(left) != 2 || left[0].Path != ghost || left[1].Path != `C:\x\other.exe` {
		t.Fatalf("left %+v", left)
	}
}
