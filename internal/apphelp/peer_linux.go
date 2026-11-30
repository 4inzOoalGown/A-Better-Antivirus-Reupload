package apphelp

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// peerOf asks the kernel who is on the other end of c (SO_PEERCRED: what
// it was when it connected, whatever it says).
func peerOf(c *net.UnixConn) (Peer, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var cred *unix.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return Peer{}, err
	}
	if cerr != nil {
		return Peer{}, cerr
	}
	p := Peer{UID: cred.Uid, PID: int(cred.Pid)}
	if p.PID <= 0 {
		return p, errors.New("no process on the other end")
	}
	p.Start, _ = procStart(p.PID)
	p.Exe, _ = os.Readlink(fmt.Sprintf("/proc/%d/exe", p.PID))
	return p, nil
}

// procStart is when process pid started (clock ticks since boot: field 22
// of /proc/<pid>/stat), which tells it from a later process with its pid.
func procStart(pid int) (uint64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')') // the name may hold anything, ")" too
	if i < 0 {
		return 0, errors.New("odd stat")
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0, errors.New("short stat")
	}
	return strconv.ParseUint(f[19], 10, 64)
}

// sameProgram reports whether exe (what /proc/<pid>/exe says) is the
// program at want.
func sameProgram(exe, want string) bool {
	return exe != "" && want != "" && exe == want && rootsFile(exe)
}
