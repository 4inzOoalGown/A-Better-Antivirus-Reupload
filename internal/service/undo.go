package service

// Ransomware undo, the service's side (docs/ransomware-undo.md): copies on
// a schedule and after a stealer's catch, pruning, the copies a ransomware
// catch needs held, and the tripwire on ABA's own copies.

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/undo"
)

// How often the service looks after the copies (pruning, a scheduled copy
// when one is due), and looks for ABA's copies having vanished. Looking
// after them talks to the Volume Shadow Copy service, which then stays up a
// few minutes: not more often than this. Looking for vanished copies
// doesn't (see undo.System.Gone).
const (
	undoEvery  = 30 * time.Minute
	undoWatch  = time.Minute
	undoSettle = 2 * time.Minute // after the service starts
)

type undoState struct {
	undoMu   sync.Mutex // one copy job at a time
	undoSeen sync.Map   // alert IDs already handled
	undoKick chan struct{}
}

func (s *server) undoCfg() *config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg == nil || !s.cfg.Undo.On {
		return nil
	}
	return s.cfg
}

// undoLoop runs until ctx is done.
func (s *server) undoLoop(ctx context.Context) {
	if undo.Sys().Supported() != nil {
		return
	}
	s.undoKick = make(chan struct{}, 1)
	sleep(ctx, undoSettle)
	s.safe("ransomware undo", s.undoMaintain)
	tick := time.NewTicker(undoEvery)
	watch := time.NewTicker(undoWatch)
	if runtime.GOOS != "windows" {
		watch.Reset(10 * time.Minute) // listing a Mac's snapshots runs tmutil
	}
	defer tick.Stop()
	defer watch.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.safe("ransomware undo", s.undoMaintain)
		case <-s.undoKick:
			s.safe("ransomware undo", s.undoMaintain)
		case <-watch.C:
			s.safe("ransomware undo tripwire", s.undoWatch)
		}
	}
}

// undoMaintain prunes ABA's copies, notes each disk's room, and takes a
// copy when one is due.
func (s *server) undoMaintain() {
	cfg := s.undoCfg()
	if cfg == nil {
		return
	}
	s.undoMu.Lock()
	defer s.undoMu.Unlock()
	sys, now := undo.Sys(), time.Now()
	s.undoWatchLocked(cfg)
	if drops, err := undo.PruneNow(sys, cfg, now); err != nil {
		s.log.Printf("ransomware undo: pruning: %v", err)
	} else {
		for _, d := range drops {
			s.log.Printf("ransomware undo: deleted ABA's copy %s from %s: %s", d.Copy.ID, d.Copy.Created.Local().Format(time.DateTime), d.Why)
		}
	}
	if undo.DueNow(sys, cfg, now) {
		s.undoTake(cfg, "scheduled")
	}
	s.undoDisks(cfg)
}

func (s *server) undoTake(cfg *config.Config, why string) {
	made, skipped, err := undo.Take(undo.Sys(), cfg, time.Now())
	for _, c := range made {
		s.log.Printf("ransomware undo: took a copy (%s): %s", why, c.ID)
	}
	for _, sk := range skipped {
		s.log.Printf("ransomware undo: no copy (%s): %s", why, sk)
	}
	if err != nil {
		s.log.Printf("ransomware undo: copy failed (%s): %v", why, err)
	}
}

// undoDisks notes each disk's room for the app and `aba undo`.
func (s *server) undoDisks(cfg *config.Config) {
	sys := undo.Sys()
	vols, err := undo.Volumes(sys, cfg.User)
	if err != nil {
		return
	}
	var disks []config.UndoDisk
	for _, v := range vols {
		sp, err := sys.Space(v)
		if err != nil && sp.Total == 0 {
			continue
		}
		disks = append(disks, config.UndoDisk{Volume: v, Total: sp.Total, Free: sp.Free, Known: sp.Known, Used: sp.Used, Max: sp.Max, At: time.Now()})
	}
	config.UpdateState(func(st *config.State) error {
		if st.Undo == nil {
			st.Undo = &config.UndoState{}
		}
		st.Undo.Disks = disks
		return nil
	})
}

func (s *server) undoWatch() {
	cfg := s.undoCfg()
	if cfg == nil {
		return
	}
	if !s.undoMu.TryLock() {
		return // a copy job is running: it may be deleting ABA's own
	}
	defer s.undoMu.Unlock()
	s.undoWatchLocked(cfg)
}

// undoWatchLocked: ABA's copies that vanished without ABA. Windows dropping
// the oldest to make room is noted; anything else is what ransomware does
// first, with administrator rights: a critical alert, now (on a Mac, where
// macOS deletes snapshots by itself after a day, only the log and doctor).
func (s *server) undoWatchLocked(cfg *config.Config) {
	gone, evicted := undo.Vanished(undo.Sys(), cfg)
	if len(gone) == 0 {
		return
	}
	var ids []string
	for _, g := range gone {
		ids = append(ids, g.ID)
	}
	if evicted {
		s.log.Printf("ransomware undo: the system removed ABA's oldest cop%s to make room: %s", plural(len(gone)), strings.Join(ids, ", "))
		return
	}
	s.log.Printf("ransomware undo: ABA's cop%s vanished without ABA: %s", plural(len(gone)), strings.Join(ids, ", "))
	if runtime.GOOS != "windows" {
		return
	}
	summary := fmt.Sprintf("%d of ABA's restore copies of your disk were deleted, and not by ABA or by Windows making room. "+
		"Ransomware deletes them first, with administrator rights, just before it encrypts. If you didn't do this "+
		"(System Protection, Disk Cleanup, vssadmin), unplug this PC from the network now and check it.", len(gone))
	s.eng.SystemAlert(alerts.KindTamper, config.TierCritical, "Something deleted ABA's restore copies", summary, nil)
}

func plural(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

// undoOnAlert is told about every alert as it's saved: a ransomware catch
// holds the copies from before it; another critical catch (a stealer, a
// loader: ransomware often comes second) takes one more copy, at most one
// an hour.
func (s *server) undoOnAlert(a *alerts.Alert) {
	if a == nil || a.Test || a.Tier != config.TierCritical || a.Kind == alerts.KindTamper {
		return
	}
	cfg := s.undoCfg()
	if cfg == nil {
		return
	}
	if _, done := s.undoSeen.LoadOrStore(a.ID, true); done {
		return
	}
	// Ransomware mostly reads a file before it rewrites it: a reader's
	// catch holds the copies from before it too.
	if undo.Offer(a) {
		undo.HoldCopies(a, time.Now())
		s.log.Printf("ransomware undo: holding ABA's copies from before %s for alert %s", a.Time.Local().Format(time.DateTime), a.ID)
	}
	if undo.Ransomware(a) {
		return // a copy now would hold the damage
	}
	switch a.Kind {
	case alerts.KindRead, alerts.KindClipper, alerts.KindMiner:
	default:
		return
	}
	go s.safe("ransomware undo (catch)", func() {
		s.undoMu.Lock()
		defer s.undoMu.Unlock()
		st, _ := config.LoadState()
		if st != nil && st.Undo != nil && time.Since(st.Undo.LastCatchCopy) < undo.CatchEvery {
			return
		}
		config.UpdateState(func(st *config.State) error {
			if st.Undo == nil {
				st.Undo = &config.UndoState{}
			}
			st.Undo.LastCatchCopy = time.Now()
			return nil
		})
		s.undoTake(cfg, "after catch "+a.ID)
	})
}

// undoHealth is the health list's line.
func (s *server) undoHealth(add func(name string, ok bool, detail string)) {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil || !cfg.Undo.On {
		return
	}
	st, _ := config.LoadState()
	us := undo.StatusOf(undo.Sys(), cfg, st, time.Now())
	switch {
	case !us.Supported:
		add("Ransomware undo", false, us.Why)
	case us.Problem != "":
		add("Ransomware undo", false, us.Problem)
	case us.Copies == 0:
		add("Ransomware undo", true, "on; the first copy is being taken")
	default:
		add("Ransomware undo", true, fmt.Sprintf("on, %d cop%s, the newest from %s", us.Copies, plural(us.Copies), us.Newest.Local().Format("15:04")))
	}
}
