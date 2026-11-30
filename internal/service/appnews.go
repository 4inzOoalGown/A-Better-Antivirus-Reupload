package service

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/session"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// The one notification after an update brought the desktop app
// (config.State.AppNews), and what the service puts right once for it.

// appNewsMu: one check at a time (the health tick, the minute after start
// and KeepApp's "installed" may meet): never two notifications.
var appNewsMu sync.Mutex

// appNewsExpiry: news owed this long without the app being able to run
// (no desktop, the app left broken) isn't news any more.
const appNewsExpiry = 14 * 24 * time.Hour

// appNewsStart runs once when the service starts:
//   - an update by hand from v0.10.x ran the old version's code: it never
//     owed the news nor refreshed ABA's entries (Installed apps, Start menu,
//     the notifications' name and icon). An install with no first-install
//     mark in the "What's new" list, nothing said about the news yet, and
//     the app still to come is such an update: the news is owed now. And the
//     entries are refreshed once per version.
//   - a first install that couldn't write its "What's new" list: again.
func (s *server) appNewsStart() {
	st, err := config.LoadState()
	if err != nil {
		return
	}
	if st.AppRefreshed != Version {
		if err := install.RefreshApp(Version); err != nil {
			s.log.Printf("app news: refreshing ABA's entries for %s: %v", Version, err)
		}
		config.UpdateState(func(st *config.State) error { st.AppRefreshed = Version; return nil })
	}
	if st.WhatsNewBase != "" {
		if err := whatsnew.MarkFresh(st.WhatsNewBase); err != nil {
			s.log.Printf("app news: the first install's What's new list: %v", err)
		} else {
			config.UpdateState(func(st *config.State) error { st.WhatsNewBase = ""; return nil })
		}
	}
	if oweOnStart(st, whatsnew.Load().Base, update.AppArrives()) {
		config.UpdateState(func(st *config.State) error {
			if st.AppNews == "" {
				st.AppNews, st.AppNewsSince = config.AppNewsOwed, time.Now()
			}
			return nil
		})
		s.log.Printf("app news: updated from a version without the app; owed once it's here")
	}
}

// oweOnStart: the news is owed at start (see appNewsStart).
func oweOnStart(st *config.State, base string, arrives bool) bool {
	return st.AppNews == "" && st.WhatsNewBase == "" && base == "" && arrives
}

// appNewsCheck shows, once, the notification that an update brought the
// desktop app: as soon as the app is there and can run, to whoever is
// signed in. Never after a first install (only an update owes it). Left out
// since (aba-app.off), or two weeks without being able to show it: dropped.
// Clicking it opens nothing: it says where the app is (the app runs as
// administrator, and only a catch opens it by itself).
func (s *server) appNewsCheck() {
	if !appNewsMu.TryLock() {
		return
	}
	defer appNewsMu.Unlock()
	st, err := config.LoadState()
	if err != nil || st.AppNews != config.AppNewsOwed {
		return
	}
	switch appNewsNow(st, install.AppWanted(), notify.AppAvailable(), time.Now()) {
	case "drop":
		config.UpdateState(func(st *config.State) error { st.AppNews = config.AppNewsDropped; return nil })
		s.log.Printf("app news: dropped (the app was left out, or couldn't run for two weeks)")
		return
	case "wait":
		if st.AppNewsSince.IsZero() {
			config.UpdateState(func(st *config.State) error { st.AppNewsSince = time.Now(); return nil })
		}
		return
	}
	note, _ := json.Marshal(notify.Envelope{AppArrived: true})
	if n, err := session.LaunchWithInput(s.cliExe, note, "notify"); err != nil || n == 0 {
		return // nobody signed in yet: try again at the next check
	}
	config.UpdateState(func(st *config.State) error { st.AppNews = config.AppNewsSent; return nil })
	s.log.Printf("app news: told whoever is signed in that ABA has an app now")
}

// appNewsNow decides what to do with owed news: "show", "wait" or "drop".
func appNewsNow(st *config.State, wanted, available bool, now time.Time) string {
	switch {
	case !wanted:
		return "drop"
	case available:
		return "show"
	case !st.AppNewsSince.IsZero() && now.Sub(st.AppNewsSince) > appNewsExpiry:
		return "drop"
	}
	return "wait"
}
