//go:build darwin && !cgo

package apphelp

import "golang.org/x/sys/unix"

// (Builds without cgo, for vetting from elsewhere: ABA's macOS builds use
// cgo, peerpath_darwin_cgo.go.)

func tokenPID(fd int) (int, error) { return unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID) }

func procPath(pid int) (string, error) { return procExe(pid) }
