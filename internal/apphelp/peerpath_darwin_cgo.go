//go:build darwin && cgo

package apphelp

/*
#include <libproc.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <bsm/libbsm.h>

static int aba_token_pid(int fd) {
	audit_token_t tok;
	socklen_t n = sizeof tok;
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &tok, &n) != 0 || n != sizeof tok) return -1;
	return audit_token_to_pid(tok);
}
*/
// #cgo LDFLAGS: -lbsm
import "C"

import (
	"errors"
	"unsafe"
)

// tokenPID is the pid in the peer's audit token.
func tokenPID(fd int) (int, error) {
	pid := int(C.aba_token_pid(C.int(fd)))
	if pid <= 0 {
		return 0, errors.New("no audit token")
	}
	return pid, nil
}

// procPath is the program process pid runs, as the kernel knows it.
func procPath(pid int) (string, error) {
	buf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	n := C.proc_pidpath(C.int(pid), unsafe.Pointer(&buf[0]), C.uint32_t(len(buf)))
	if n <= 0 {
		return "", errors.New("no path for that process")
	}
	return string(buf[:n]), nil
}
