package procinfo

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Access rights to a process that let the holder put code into it and run
// it: write its memory, or start a thread in it.
const InjectAccess = windows.PROCESS_VM_WRITE | windows.PROCESS_CREATE_THREAD

// Holder is another process holding a handle to a process.
type Holder struct {
	PID    uint32
	Access uint32 // the rights its handles grant, together
}

// HandleHolders lists the other processes holding a handle to process pid
// that grants any of the rights in mask (InjectAccess: the ones that could
// have put code into it). The process itself isn't listed. Windows keeps one
// kernel object per process, so ABA finds it by opening a handle of its own
// and looks for every other handle to the same object.
func HandleHolders(pid uint32, mask uint32) ([]Holder, error) { return holders(pid, mask, true) }

// holders is HandleHolders; skipSelf leaves this process's own handles out.
func holders(pid uint32, mask uint32, skipSelf bool) ([]Holder, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	self := uint32(os.Getpid())
	all, err := systemHandles(nil)
	if err != nil {
		return nil, err
	}
	var obj uintptr
	for i := range all {
		if uint32(all[i].UniqueProcessID) == self && all[i].HandleValue == uintptr(h) { // (only rights to look: never a match below)
			obj = all[i].Object
			break
		}
	}
	if obj == 0 {
		return nil, errors.New("the process's own entry isn't in the handle list")
	}
	var out []Holder
	at := map[uint32]int{}
	for i := range all {
		e := &all[i]
		holder := uint32(e.UniqueProcessID)
		if e.Object != obj || (skipSelf && holder == self) || holder == pid || e.GrantedAccess&mask == 0 {
			continue
		}
		if j, ok := at[holder]; ok {
			out[j].Access |= e.GrantedAccess
			continue
		}
		at[holder] = len(out)
		out = append(out, Holder{PID: holder, Access: e.GrantedAccess})
	}
	return out, nil
}
