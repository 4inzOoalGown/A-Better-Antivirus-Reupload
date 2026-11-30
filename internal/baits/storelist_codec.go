package baits

// How storelist.txt is scrambled into storelist.bin, the copy macOS builds
// carry (see storelist.go).

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

// substitution is a fixed shuffle of the 256 byte values (enc) and its
// undoing (dec). A byte-for-byte substitution rather than compression or a
// keystream on purpose: the result keeps the look of text (machine-learning
// scanners mark random-looking data in a program as packed malware; one did,
// Elastic, when this list was compressed and XORed). Used only on macOS.
func substitution() (enc, dec [256]byte) {
	for i := range enc {
		enc[i] = byte(i)
	}
	x := uint32(0x5ab1e5ed)
	for i := 255; i > 0; i-- {
		x = x*1664525 + 1013904223
		k := int(x>>16) % (i + 1)
		enc[i], enc[k] = enc[k], enc[i]
	}
	for i, c := range enc {
		dec[c] = byte(i)
	}
	return enc, dec
}

// encodeStoreList turns storelist.txt into what storelist.bin holds: the
// text's SHA-256, then the text with every byte substituted.
func encodeStoreList(text []byte) ([]byte, error) {
	sum := sha256.Sum256(text)
	enc, _ := substitution()
	out := append([]byte(nil), sum[:]...)
	for _, c := range text {
		out = append(out, enc[c])
	}
	return out, nil
}

// unpackStoreList is storelist.bin back to the text of storelist.txt.
func unpackStoreList(bin []byte) ([]byte, error) {
	if len(bin) < sha256.Size {
		return nil, errors.New("too short")
	}
	_, dec := substitution()
	text := make([]byte, 0, len(bin)-sha256.Size)
	for _, c := range bin[sha256.Size:] {
		text = append(text, dec[c])
	}
	if sum := sha256.Sum256(text); !bytes.Equal(sum[:], bin[:sha256.Size]) {
		return nil, errors.New("checksum mismatch")
	}
	return text, nil
}
