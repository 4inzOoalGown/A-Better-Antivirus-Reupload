package procinfo

import (
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// A process holding a handle that can write into another (or start a thread
// in it) is listed as its holder, with the rights it has; a handle that can
// only look isn't.
func TestHandleHolders(t *testing.T) {
	cmd := exec.Command("cmd.exe", "/c", "ping -n 30 127.0.0.1 >nul")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	pid := uint32(cmd.Process.Pid)
	self := uint32(os.Getpid())

	// ABA leaves itself out (HandleHolders); here the test is the holder.
	if hs, err := HandleHolders([]uint32{pid}, InjectAccess); err != nil || hasHolder(hs, self) {
		t.Fatalf("ABA's own handles listed: %+v %v", hs, err)
	}
	hs, err := holders([]uint32{pid}, InjectAccess, false)
	if err != nil {
		t.Fatal(err)
	}
	var seen *Holder
	for i := range hs {
		if hs[i].PID == self {
			seen = &hs[i]
		}
		if hs[i].PID == pid && hs[i].Target == pid {
			t.Fatalf("the process itself is listed: %+v", hs)
		}
	}
	// exec.Cmd holds the child's process handle with all access: it is a holder.
	if seen == nil || seen.Target != pid || seen.Access&windows.PROCESS_VM_WRITE == 0 {
		t.Fatalf("this test process holds a full handle to its child and isn't listed: %+v", hs)
	}
	// A handle that can only look doesn't count.
	look, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(os.Getppid()))
	if err == nil {
		defer windows.CloseHandle(look)
		if hs, _ := holders([]uint32{uint32(os.Getppid())}, InjectAccess, false); hasHolder(hs, self) {
			t.Fatalf("a look-only handle counted: %+v", hs)
		}
	}
}

func hasHolder(hs []Holder, pid uint32) bool {
	for _, h := range hs {
		if h.PID == pid {
			return true
		}
	}
	return false
}
