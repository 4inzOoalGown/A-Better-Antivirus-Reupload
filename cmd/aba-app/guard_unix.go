//go:build linux || darwin

package main

// The guard on macOS and Linux (guard_linux.c, guard_darwin.m). The app
// isn't an administrator's program here (docs/app-unix.md): its window runs
// with the person's own rights, and what needs root is asked of the
// service, which checks every request itself. So the guard isn't what
// keeps root safe; it keeps the window on the app's own page (Wails already
// refuses bridge calls from anything else), with no new windows, downloads
// or permissions, and the self-test checks it as on Windows.

/*
#include <stdlib.h>
void aba_guard_try(void);
int aba_guard_state(void);
long aba_guard_count(int which);
const char *aba_guard_last(void);
const char *aba_engine(void);
const char *aba_guard_trouble(void);
void aba_guard_debug(int on);
void aba_gl_renderer(char *out, int n);
void aba_show_private(const char *title, const char *text);
*/
import "C"

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"sync"
	"time"
	"unsafe"
)

// startOrigin is where Wails serves the page on macOS and Linux (its own
// URL scheme, answered in the process: no socket).
const startOrigin = "wails://wails"

// allowedNavigation reports whether the WebView may go to uri: only the
// app's own page.
func allowedNavigation(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	return u.Scheme == "wails" && u.Host == "wails" && u.User == nil && u.Opaque == "" && u.Port() == ""
}

//export abaAllowedNavigation
func abaAllowedNavigation(uri *C.char) C.int {
	if allowedNavigation(C.GoString(uri)) {
		return 1
	}
	return 0
}

type guard struct {
	mu   sync.Mutex
	err  error
	done chan struct{}
	once sync.Once
}

func newGuard() *guard { return &guard{done: make(chan struct{})} }

// attach puts the guard in place, once the WebView is there (Wails makes it
// on its own thread).
func (g *guard) attach(ctx context.Context, _ string) {
	var err error
	for end := time.Now().Add(15 * time.Second); ; {
		switch C.aba_guard_state() {
		case 1:
			err = nil
		case -1:
			err = errors.New("guard: " + C.GoString(C.aba_guard_last()))
		default:
			if time.Now().After(end) {
				err = errors.New("guard: the WebView never appeared")
				break
			}
			C.aba_guard_try()
			time.Sleep(100 * time.Millisecond)
			continue
		}
		break
	}
	g.mu.Lock()
	g.err = err
	g.mu.Unlock()
	g.once.Do(func() { close(g.done) })
}

// wait waits (at most d, 0: for ever) for attach and returns its error.
func (g *guard) wait(d time.Duration) error {
	if d > 0 {
		select {
		case <-g.done:
		case <-time.After(d):
			return errors.New("guard: not in place yet")
		}
	} else {
		<-g.done
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.err
}

func (g *guard) status() GuardStatus {
	s := GuardStatus{
		Navigations: int64(C.aba_guard_count(0)), Frames: int64(C.aba_guard_count(1)),
		NewWindows: int64(C.aba_guard_count(2)), Downloads: int64(C.aba_guard_count(3)),
		LastBlocked: C.GoString(C.aba_guard_last()),
	}
	select {
	case <-g.done:
		g.mu.Lock()
		if g.err != nil {
			s.Error = g.err.Error()
		} else {
			s.OK = true
		}
		g.mu.Unlock()
	default:
		s.Error = "not in place yet"
	}
	return s
}

// permissionsDenied: what the guard turned down (notifications, camera…).
func permissionsDenied() int64 { return int64(C.aba_guard_count(4)) }

func engineName() string { return C.GoString(C.aba_engine()) }

// glRenderer is the OpenGL renderer programs get here ("" if unknown).
func glRenderer() string {
	buf := make([]byte, 256)
	C.aba_gl_renderer((*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	return C.GoString((*C.char)(unsafe.Pointer(&buf[0])))
}

// softwareGL reports whether that renderer is a software one (no GPU).
func softwareGL(renderer string) bool {
	return softwareRe.MatchString(renderer)
}

var softwareRe = regexp.MustCompile(`(?i)llvmpipe|softpipe|swrast|swiftshader|lavapipe|software`)

// pageTrouble: what went wrong with the page's own process or its loading
// ("" if nothing), for the self-test and the debug log.
func pageTrouble() string { return C.GoString(C.aba_guard_trouble()) }

// debugPage: the page's console messages go to standard output (the
// self-test on a machine without a screen of its own).
func debugPage(on bool) {
	if on {
		C.aba_guard_debug(1)
	}
}

// showPrivate shows a secret in a window of the app's own (a GTK dialog, an
// NSAlert), never on the page, and waits until it's closed.
func showPrivate(title, text string) error {
	t, x := C.CString(title), C.CString(text)
	defer C.free(unsafe.Pointer(t))
	defer C.free(unsafe.Pointer(x))
	C.aba_show_private(t, x)
	return nil
}
