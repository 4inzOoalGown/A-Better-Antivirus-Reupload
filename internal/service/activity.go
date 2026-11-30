package service

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/activity"
	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
	"github.com/vulnix0x4/a-better-antivirus/internal/platform"
	"github.com/vulnix0x4/a-better-antivirus/internal/weekly"
)

// startActivity opens the day-by-day counts (package activity) and has the
// engine count every bait touch into them. Before the watchers start: no
// touch goes uncounted.
func (s *server) startActivity() {
	s.act = activity.Open(activity.File(), func() []*alerts.Alert {
		list, _ := alerts.List(alerts.Window)
		return list
	}, time.Now(), s.log.Printf)
	s.eng.Touched = s.act.Touch
}

// saveActivity takes NetShield's count of today's blocks and writes the
// counts out if anything changed (every minute, and as the service stops).
func (s *server) saveActivity() {
	if day, n, ok := shieldToday(); ok {
		s.act.Blocked(day, n)
	}
	s.act.Flush()
}

// weeklySending: a summary is on its way (sending takes up to a minute and
// a half with its tries; the main loop doesn't wait for it).
var weeklySending atomic.Bool

// weeklyCheck sends the weekly phone summary when it's due (package weekly).
func (s *server) weeklyCheck() {
	s.mu.Lock()
	cfg, sec, dial := s.cfg, s.secrets, s.dial
	s.mu.Unlock()
	if cfg == nil || !cfg.WeeklySummary || sec == nil || !sec.Phone.Enabled() || weeklySending.Load() {
		return
	}
	now := time.Now()
	st, err := config.LoadState()
	if err != nil || !weekly.Due(now, cfg.WeeklySince, st.Weekly) {
		return
	}
	list, _ := alerts.List(alerts.Window)
	var days []activity.Day
	if l := s.act.Snapshot(); l != nil {
		days = l.Last(7, now)
	}
	w := weekly.This(now, st, list, days, cfg.NetShield.On)
	w.Computer = notify.MachineName()
	title, body := weekly.Message(w, platform.PC)
	// The try is on record before it's made: a service that stops halfway
	// doesn't send it twice.
	config.UpdateState(func(st *config.State) error { st.Weekly = weekly.Tried(st.Weekly, now, false); return nil })
	weeklySending.Store(true)
	go func() {
		defer weeklySending.Store(false)
		snd := notify.NewSender(sec.Phone, dial)
		var err error
		for i := 0; i < 3; i++ {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err = snd.Send(ctx, notify.Message{Title: title, Body: body, Priority: 2})
			cancel()
			if err == nil {
				config.UpdateState(func(st *config.State) error { st.Weekly.Sent = time.Now(); return nil })
				s.log.Printf("weekly summary sent")
				return
			}
			time.Sleep(time.Duration(2<<i) * time.Second)
		}
		s.log.Printf("weekly summary: %v (tried again in an hour)", err)
	}()
}
