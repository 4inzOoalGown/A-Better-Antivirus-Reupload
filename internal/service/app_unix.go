//go:build linux || darwin

package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/apphelp"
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
	return rootOnly(p)
}

// rootOnly checks that p and every folder above it are root's and that
// nobody else may write to them (a folder that others may write to has to
// keep their hands off what's root's: the sticky bit).
func rootOnly(p string) error {
	for cur := p; ; cur = filepath.Dir(cur) {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("can't tell whose " + cur + " is")
		}
		if st.Uid != 0 {
			return fmt.Errorf("%s isn't root's", cur)
		}
		perm := fi.Mode()
		writable := perm.Perm()&0o022 != 0
		// /Applications is root's and the admin group's to write: they can
		// rename what's in it, never change what's inside a root bundle.
		adminApps := cur == "/Applications" && st.Gid == 80 && perm.Perm()&0o002 == 0
		if writable && !(fi.IsDir() && perm&os.ModeSticky != 0) && !adminApps {
			return fmt.Errorf("others may change %s", cur)
		}
		if cur == "/" {
			return nil
		}
	}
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
		var input []byte
		if p.Admin {
			input = []byte(h.Mint(p.UID) + "\n")
		}
		l, err := session.LaunchAppFor(p, paths.InstalledApp(), input, "--alert", a.ID, "--from-service")
		if err != nil {
			s.log.Printf("desktop app: opening it for uid %d: %v", p.UID, err)
			continue
		}
		opened++
		view := "locked view"
		if p.Admin {
			view = "full view"
		}
		s.log.Printf("desktop app: opened for alert %s for uid %d (%s)", a.ID, p.UID, view)
		go s.safe("desktop app watch", func() {
			defer l.Close()
			shown := func() bool { return h.Shown(p.UID, a.ID) }
			if !waitAppShown(l, shown, p.Admin, appShowTimeout, 500*time.Millisecond, time.Sleep) {
				_, code := l.Exited()
				s.log.Printf("desktop app: didn't show alert %s for uid %d (exit code %d): the popup instead", a.ID, p.UID, code)
				fallback(p.UID)
			}
		})
	}
	return opened > 0
}
