package apphelp

import (
	"encoding/binary"
	"errors"
	"net"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// peerOf asks the kernel who is on the other end of c: LOCAL_PEERCRED
// (uid), and the process from its audit token (LOCAL_PEERTOKEN), as they
// were when it connected. A process that started after the connection was
// accepted isn't the one that connected (its pid was reused): refused.
// Its program is the kernel's path for it (proc_pidpath), not its own word.
func peerOf(c *net.UnixConn) (Peer, error) {
	accepted := uint64(time.Now().UnixMicro())
	raw, err := c.SyscallConn()
	if err != nil {
		return Peer{}, err
	}
	var xu *unix.Xucred
	var pid int
	var e1, e2 error
	if err := raw.Control(func(fd uintptr) {
		xu, e1 = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		pid, e2 = tokenPID(int(fd))
	}); err != nil {
		return Peer{}, err
	}
	if e1 != nil {
		return Peer{}, e1
	}
	if e2 != nil {
		return Peer{}, e2
	}
	p := Peer{UID: xu.Uid, PID: pid}
	if pid <= 0 {
		return p, errors.New("no process on the other end")
	}
	p.Start, _ = procStart(pid)
	if p.Start == 0 || p.Start > accepted {
		return p, errors.New("the process that connected is gone")
	}
	p.Exe, _ = procPath(pid)
	return p, nil
}

// procStart is when process pid started (microseconds since 1970), which
// tells it from a later process with its pid.
func procStart(pid int) (uint64, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	if int(kp.Proc.P_pid) != pid {
		return 0, errors.New("no such process")
	}
	t := kp.Proc.P_starttime
	return uint64(t.Sec)*1e6 + uint64(t.Usec), nil
}

// procExe is the program process pid runs (the path it was started by,
// from kern.procargs2).
func procExe(pid int) (string, error) {
	b, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", err
	}
	if len(b) < 5 {
		return "", errors.New("short procargs")
	}
	_ = binary.LittleEndian.Uint32(b) // argc
	rest := b[4:]
	for i, c := range rest {
		if c == 0 {
			return string(rest[:i]), nil
		}
	}
	return "", errors.New("odd procargs")
}

// sameProgram reports whether exe (the path the process was started by) is
// the program at want, wherever links lead.
func sameProgram(exe, want string) bool {
	if exe == "" || want == "" || !filepath.IsAbs(exe) {
		return false
	}
	a, err1 := filepath.EvalSymlinks(exe)
	b, err2 := filepath.EvalSymlinks(want)
	return err1 == nil && err2 == nil && a == b && rootsFile(a)
}
