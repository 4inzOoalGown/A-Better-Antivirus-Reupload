//go:build linux || darwin

package apphelp

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// Peer is the process on the other end of a connection.
type Peer struct {
	UID   uint32
	PID   int
	Start uint64 // when it started (to tell it from a later one with its pid)
	Exe   string // its program
}

// rootsFile: the program at p is root's and nobody else may change it (the
// folders it's in are the install's: root's, checked when it's installed).
func rootsFile(p string) bool {
	var st unix.Stat_t
	return unix.Stat(p, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == 0 && st.Mode&0o022 == 0
}

// writeWithFile sends b with f's descriptor attached.
func writeWithFile(c *net.UnixConn, b []byte, f *os.File) error {
	n, oobn, err := c.WriteMsgUnix(b, unix.UnixRights(int(f.Fd())), nil)
	if err != nil {
		return err
	}
	if oobn == 0 {
		return errors.New("the descriptor wasn't sent")
	}
	if n < len(b) {
		_, err = c.Write(b[n:])
	}
	return err
}

// readAll reads c to its end, and the descriptor that came with it, if any
// (any more are closed).
func readAll(c *net.UnixConn, max int) ([]byte, *os.File, error) {
	var out []byte
	var file *os.File
	buf := make([]byte, 64<<10)
	oob := make([]byte, unix.CmsgSpace(4*4))
	for {
		n, oobn, _, _, err := c.ReadMsgUnix(buf, oob)
		if oobn > 0 {
			if msgs, perr := unix.ParseSocketControlMessage(oob[:oobn]); perr == nil {
				for _, m := range msgs {
					fds, _ := unix.ParseUnixRights(&m)
					for _, fd := range fds {
						unix.CloseOnExec(fd)
						if file == nil {
							pollable(fd)
							file = os.NewFile(uintptr(fd), "aba-output")
						} else {
							unix.Close(fd)
						}
					}
				}
			}
		}
		out = append(out, buf[:n]...)
		if len(out) > max {
			if file != nil {
				file.Close()
			}
			return nil, nil, errors.New("answer too long")
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) || isEOF(err) {
				return out, file, nil
			}
			if file != nil {
				file.Close()
			}
			return nil, nil, err
		}
		if n == 0 && oobn == 0 {
			return out, file, nil
		}
	}
}
