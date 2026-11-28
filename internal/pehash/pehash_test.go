package pehash

import (
	"encoding/binary"
	"os"
	"testing"
)

// A program and the same program "signed" (a certificate table appended,
// its directory entry and the checksum set) have the same digest; any other
// change gives another.
func TestDigestIgnoresTheSignature(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	d, err := Digest(b)
	if err != nil {
		t.Skipf("this test binary isn't a Windows program: %v", err)
	}
	le := binary.LittleEndian
	pe := int(le.Uint32(b[0x3C:]))
	opt := pe + 24
	dirs := opt + 112
	if le.Uint16(b[opt:]) == 0x10b {
		dirs = opt + 96
	}
	signed := append([]byte{}, b...)
	if le.Uint32(signed[dirs+32+4:]) != 0 {
		t.Skip("already signed")
	}
	at := len(signed)
	cert := make([]byte, 1024)
	for i := range cert {
		cert[i] = byte(i)
	}
	signed = append(signed, cert...)
	le.PutUint32(signed[dirs+32:], uint32(at))
	le.PutUint32(signed[dirs+36:], uint32(len(cert)))
	le.PutUint32(signed[opt+64:], 0x12345678)
	if s, err := Digest(signed); err != nil || s != d {
		t.Fatalf("signed digest %s, %v; want %s", s, err, d)
	}
	changed := append([]byte{}, b...)
	changed[len(changed)/2] ^= 1
	if c, _ := Digest(changed); c == d {
		t.Fatal("a changed program has the same digest")
	}
}

func TestDigestRefusesNonsense(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("MZ"), make([]byte, 4096)} {
		if _, err := Digest(b); err == nil {
			t.Errorf("Digest(%d bytes) worked", len(b))
		}
	}
}
