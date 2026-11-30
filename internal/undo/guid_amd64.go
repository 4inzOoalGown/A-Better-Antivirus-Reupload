//go:build windows

// (ABA ships Windows builds for amd64 and arm64 only: a 386 build has no
// guidArg and doesn't compile, on purpose.)

package undo

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// guidArg is a GUID passed by value: on x64 Windows, a 16-byte argument
// goes as a pointer to it.
func guidArg(g *windows.GUID) []uintptr { return []uintptr{uintptr(unsafe.Pointer(g))} }
