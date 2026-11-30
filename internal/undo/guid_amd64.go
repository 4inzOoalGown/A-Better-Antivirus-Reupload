//go:build windows

package undo

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// guidArg is a GUID passed by value: on x64 Windows, a 16-byte argument
// goes as a pointer to it.
func guidArg(g *windows.GUID) []uintptr { return []uintptr{uintptr(unsafe.Pointer(g))} }
