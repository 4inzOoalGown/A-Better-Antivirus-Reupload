//go:build windows

// (ABA ships Windows builds for amd64 and arm64 only: a 386 build has no
// guidArg and doesn't compile, on purpose.)

package undo

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// guidArg is a GUID passed by value: on Arm64 Windows, a 16-byte argument
// goes in two registers.
func guidArg(g *windows.GUID) []uintptr {
	b := (*[2]uint64)(unsafe.Pointer(g))
	return []uintptr{uintptr(b[0]), uintptr(b[1])}
}
