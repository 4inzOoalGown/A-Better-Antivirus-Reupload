package install

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestBundleFiles(t *testing.T) {
	p := InfoPlist("v1.2.3")
	for _, want := range []string{"<string>com.fileaccessmonitor.aba</string>", "<string>aba-app</string>", "<string>1.2.3</string>", "<string>14.0</string>", "<string>aba</string>"} {
		if !strings.Contains(p, want) {
			t.Errorf("Info.plist lacks %s", want)
		}
	}
	if b := InfoPlist("v1.2.3-beta.4"); !strings.Contains(b, "<string>1.2.3</string>") || strings.Contains(b, "beta") {
		t.Error("a beta's bundle version should be its release's numbers")
	}
	if !strings.Contains(InfoPlist("ci-xyz"), "<string>0.0.0</string>") {
		t.Error("a dev build's version isn't 0.0.0")
	}
	ic := Icns()
	if !bytes.HasPrefix(ic, []byte("icns")) || int(binary.BigEndian.Uint32(ic[4:])) != len(ic) || string(ic[8:12]) != "ic08" {
		t.Errorf("odd icns header % x", ic[:16])
	}
	if !bytes.Equal(ic[16:24], []byte("\x89PNG\r\n\x1a\n")) {
		t.Error("the icns entry isn't the PNG")
	}
}
