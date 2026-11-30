//go:build linux || darwin

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/apphelp"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
)

// The desktop app on macOS and Linux (docs/app-unix.md): its window runs as
// the person; what needs root it asks of the service, over the socket the
// app helper (package apphelp) answers on.

var (
	helperMu  sync.Mutex
	appHelper *apphelp.Server
)

func (s *server) startAppHelper(ctx context.Context) {
	h := &apphelp.Server{Socket: apphelp.SocketPath(), Grants: apphelp.GrantsPath(), AppExe: paths.InstalledApp,
		CLI: s.cliExe, Version: Version, Logf: s.log.Printf}
	ln, err := h.Listen()
	if err != nil {
		s.log.Printf("desktop app: the socket for it: %v", err)
		return
	}
	helperMu.Lock()
	appHelper = h
	helperMu.Unlock()
	go s.safe("desktop app helper", func() {
		if err := h.Serve(ctx, ln); err != nil {
			s.log.Printf("desktop app helper: %v", err)
		}
	})
}

func helper() *apphelp.Server {
	helperMu.Lock()
	defer helperMu.Unlock()
	return appHelper
}

// appReady reports whether the desktop app can open: it's installed, root's,
// in folders only root can change (the service starts it for people and
// gives it their full view).
func appReady() error {
	p := paths.InstalledApp()
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s isn't a file", p)
	}
	return install.RootOnly(p)
}

// openApp opens the desktop app on alert a for everyone at a graphical
// desktop: with the full view for an administrator (a ticket on its input:
// no password, as Windows gives the app the person's elevated token), with
// the locked view for anyone else. An app that's open already for that
// person is asked to show it. It reports whether the app is on its way
// somewhere; where it doesn't show its window in time, fallback(uid) puts
// the popup there instead.
func (s *server) openApp(a *alerts.Alert, fallback func(session uint32)) bool {
	h := helper()
	if h == nil {
		return false
	}
	if err := appReady(); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.log.Printf("desktop app: not opened (%v)", err)
		}
		return false
	}
	people, err := session.AppPeople()
	if err != nil {
		s.log.Printf("desktop app: who's at the screen: %v", err)
		return false
	}
	opened := 0
	for _, p := range people {
		h.Forget(p.UID, a.ID)
		if h.Open(p.UID, a.ID) {
			opened++
			s.log.Printf("desktop app: asked the app open for uid %d to show alert %s", p.UID, a.ID)
			go s.safe("desktop app watch", func() {
				for end := time.Now().Add(appShowTimeout); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
					if h.Shown(p.UID, a.ID) {
						return
					}
				}
				s.log.Printf("desktop app: the open app didn't show alert %s: the popup instead", a.ID)
				fallback(p.UID)
			})
			continue
		}
		if session.AppRunning(p.UID, paths.InstalledApp()) {
			// A copy without a grant is open (the locked view): a second
			// start would only hand its alert to that one and end. The popup
			// has the answers; "Open ABA" there gives the full view.
			s.log.Printf("desktop app: a locked copy is open for uid %d: the popup for alert %s", p.UID, a.ID)
			fallback(p.UID)
			continue
		}
		// The full view without a password only on a screen root vouches
		// for (Linux: logind's session controller answers it).
		full := p.Admin && p.Verified
		var input []byte
		if full {
			input = []byte(h.Mint(p.UID) + "\n")
		}
		l, err := session.LaunchAppFor(p, paths.InstalledApp(), input, "--alert", a.ID, "--from-service")
		if err != nil {
			s.log.Printf("desktop app: opening it for uid %d: %v", p.UID, err)
			continue
		}
		opened++
		view := "locked view"
		switch {
		case full:
			view = "full view"
		case p.Admin:
			view = "locked view: the screen couldn't be vouched for (" + p.Why + ")"
		}
		s.log.Printf("desktop app: opened for alert %s for uid %d (%s)", a.ID, p.UID, view)
		if !p.Verified {
			// Whatever that screen is, the popup goes where the person is.
			fallback(p.UID)
		}
		go s.safe("desktop app watch", func() {
			defer l.Close()
			if !p.Verified {
				return
			}
			shown := func() bool { return h.Shown(p.UID, a.ID) }
			if !waitAppShown(l, shown, full, false, appShowTimeout, 500*time.Millisecond, time.Sleep) {
				_, code := l.Exited()
				s.log.Printf("desktop app: didn't show alert %s for uid %d (exit code %d): the popup instead", a.ID, p.UID, code)
				fallback(p.UID)
			}
		})
	}
	return opened > 0
}
