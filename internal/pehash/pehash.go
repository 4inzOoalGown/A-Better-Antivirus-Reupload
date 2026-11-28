// Package pehash gives a Windows program's SHA-256 without its Authenticode
// signature, so a program hashed when it was built still matches once it's
// code-signed (installer/build signs in place when a release has signing
// on). aba.exe carries its desktop app's digest from the release build
// (install.appSHA256) and installs only an aba-app.exe that matches it.
package pehash

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
)

// Digest is the SHA-256 of program b with three parts left out: the header
// checksum, the certificate table's entry in the data directories, and the
// certificate table itself (the parts code signing writes). The same idea as
// Authenticode's own digest, simpler: sections aren't reordered.
func Digest(b []byte) (string, error) {
	le := binary.LittleEndian
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return "", errors.New("not a Windows program (no MZ header)")
	}
	pe := int(le.Uint32(b[0x3C:]))
	if pe < 0x40 || pe+24 > len(b) || string(b[pe:pe+4]) != "PE\x00\x00" {
		return "", errors.New("not a Windows program (no PE header)")
	}
	opt := pe + 24
	if opt+2 > len(b) {
		return "", errors.New("truncated optional header")
	}
	var numDirs, dirs int
	switch le.Uint16(b[opt:]) {
	case 0x20b: // PE32+
		numDirs, dirs = opt+108, opt+112
	case 0x10b: // PE32
		numDirs, dirs = opt+92, opt+96
	default:
		return "", errors.New("unknown optional header")
	}
	checksum := opt + 64
	sec := dirs + 4*8 // IMAGE_DIRECTORY_ENTRY_SECURITY
	if sec+8 > len(b) || le.Uint32(b[numDirs:]) < 5 {
		return "", errors.New("truncated data directories")
	}
	certAt, certSize := int(le.Uint32(b[sec:])), int(le.Uint32(b[sec+4:]))
	if certSize == 0 {
		certAt = len(b)
	}
	if certAt < sec+8 || certAt > len(b) || certSize < 0 || certAt+certSize > len(b) {
		return "", errors.New("certificate table out of bounds")
	}
	h := sha256.New()
	h.Write(b[:checksum])
	h.Write(b[checksum+4 : sec])
	h.Write(b[sec+8 : certAt])
	h.Write(b[certAt+certSize:])
	return hex.EncodeToString(h.Sum(nil)), nil
}
