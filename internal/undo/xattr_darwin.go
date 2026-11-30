package undo

import (
	"bytes"
	"os"

	"golang.org/x/sys/unix"
)

func copyXattrs(dst, src *os.File) {
	sz, err := unix.Flistxattr(int(src.Fd()), nil)
	if err != nil || sz <= 0 {
		return
	}
	buf := make([]byte, sz)
	n, err := unix.Flistxattr(int(src.Fd()), buf)
	if err != nil {
		return
	}
	for _, name := range bytes.Split(buf[:n], []byte{0}) {
		if len(name) == 0 {
			continue
		}
		vs, err := unix.Fgetxattr(int(src.Fd()), string(name), nil)
		if err != nil || vs < 0 {
			continue
		}
		v := make([]byte, vs)
		if vs, err = unix.Fgetxattr(int(src.Fd()), string(name), v); err != nil {
			continue
		}
		unix.Fsetxattr(int(dst.Fd()), string(name), v[:vs], 0)
	}
}
