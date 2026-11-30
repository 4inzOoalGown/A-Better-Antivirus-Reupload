//go:build linux || darwin

package main

import (
	"strings"
	"testing"
)

func TestAllowedNavigationUnix(t *testing.T) {
	for _, u := range []string{"wails://wails/", "wails://wails/index.html?x=1#y", "wails://wails/vendor/three/build/three.module.js"} {
		if !allowedNavigation(u) {
			t.Errorf("%s blocked", u)
		}
	}
	for _, u := range []string{"wails://wails.evil/", "wails://evil/", "wails://x@wails/", "wails://wails:8080/", "http://wails.localhost/",
		"https://example.com/", "file:///etc/passwd", "about:blank", "data:text/html,x", "javascript:alert(1)", "", "wails:wails",
		"blob:wails://wails/abc"} {
		if allowedNavigation(u) {
			t.Errorf("%s allowed", u)
		}
	}
}

func TestSelftestProblemsUnix(t *testing.T) {
	good := map[string]any{
		"gl":     map[string]any{"ok": true, "renderer": "llvmpipe (LLVM 19.1.1, 256 bits)"},
		"frames": float64(120),
		"attacks": map[string]any{"windowOpen": "blocked", "fetch": "blocked", "notifications": "denied",
			"clipboardRead": "blocked:NotAllowedError", "stillHere": true, "ipc": "threw"},
		"cspViolations": []any{map[string]any{"directive": "connect-src"}, map[string]any{"directive": "frame-src"}},
	}
	g := GuardStatus{OK: true, Navigations: 2}
	if p := selftestProblemsUnix("full", good, g); len(p) != 0 {
		t.Fatalf("good run: %q", p)
	}
	if p := selftestProblemsUnix("full", good, GuardStatus{OK: true}); len(p) == 0 || !strings.Contains(p[0], "navigation") {
		t.Errorf("no navigation blocked: %q", p)
	}
	if p := selftestProblemsUnix("full", good, GuardStatus{Error: "x"}); len(p) == 0 {
		t.Error("guard failed: passed")
	}
}

func TestReadTicket(t *testing.T) {
	tk := strings.Repeat("ab", 32)
	if got := readTicket(strings.NewReader(tk + "\n")); got != tk {
		t.Errorf("got %q", got)
	}
	for _, in := range []string{"", "x\n", strings.Repeat("ab", 31) + "\n", strings.ToUpper(tk) + "\n"} {
		if got := readTicket(strings.NewReader(in)); got != "" {
			t.Errorf("%q: got %q", in, got)
		}
	}
}

func TestSoftwareGL(t *testing.T) {
	for _, r := range []string{"llvmpipe (LLVM 19.1.1, 128 bits)", "softpipe", "SwiftShader Device", "Mesa swrast"} {
		if !softwareGL(r) {
			t.Errorf("%q: not software", r)
		}
	}
	for _, r := range []string{"", "AMD Radeon RX 7800 XT (radeonsi, navi32)", "Mesa Intel(R) Graphics (ADL GT2)", "virgl (ANGLE)", "Apple GPU"} {
		if softwareGL(r) {
			t.Errorf("%q: software", r)
		}
	}
}

func TestWindowSize(t *testing.T) {
	for _, c := range []struct{ sw, sh, w, h int }{
		{1920, 1080, 0, 0}, {2560, 1440, 0, 0}, {1440, 900, 1392, 780}, {1024, 768, 976, 648}, {800, 600, 960, 600}, {0, 0, 0, 0},
	} {
		if w, h := windowSize(c.sw, c.sh); w != c.w || h != c.h {
			t.Errorf("%dx%d: %dx%d, want %dx%d", c.sw, c.sh, w, h, c.w, c.h)
		}
	}
}
