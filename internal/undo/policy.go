package undo

import (
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Due reports whether a new scheduled copy of volume is due at now: none of
// ABA's is newer than the interval.
func Due(p Policy, copies []config.UndoCopy, volume string, now time.Time) bool {
	newest := time.Time{}
	for _, c := range copies {
		if c.Volume == volume && c.Created.After(newest) {
			newest = c.Created
		}
	}
	// A clock put back makes a "future" copy: one is due then too.
	return newest.IsZero() || now.Sub(newest) >= p.Every || newest.After(now.Add(time.Hour))
}

// Room says whether there's room for a new copy: "" if there is, or why not.
func Room(p Policy, sp Space) string {
	if sp.Total <= 0 {
		return ""
	}
	if sp.Free*100 < sp.Total*int64(p.FloorPercent) {
		return fmt.Sprintf("less than %d%% of the disk is free", p.FloorPercent)
	}
	if sp.Known && sp.abaUsed()*100 >= sp.Total*int64(p.CapPercent) {
		return fmt.Sprintf("ABA's copies already take %d%% of the disk, its limit", p.CapPercent)
	}
	return ""
}

// Drop is a copy to let go of, and why.
type Drop struct {
	Copy config.UndoCopy
	Why  string
}

// Prune is which of ABA's copies of volume to delete at now: older than
// keep (unless held), more than MaxCopies, and (oldest first, unless held)
// while the copies take more than the cap or the disk is below the floor.
// It never picks a copy that isn't in copies (ABA's own).
func Prune(p Policy, copies []config.UndoCopy, volume string, sp Space, now time.Time) []Drop {
	var mine []config.UndoCopy
	for _, c := range copies {
		if c.Volume == volume {
			mine = append(mine, c)
		}
	}
	sort.Slice(mine, func(i, j int) bool { return mine[i].Created.Before(mine[j].Created) })
	held := func(c config.UndoCopy) bool { return c.Held.After(now) }
	var drops []Drop
	gone := map[string]bool{}
	drop := func(c config.UndoCopy, why string) {
		if !gone[c.ID] {
			gone[c.ID] = true
			drops = append(drops, Drop{c, why})
		}
	}
	for _, c := range mine {
		switch {
		case !held(c) && now.Sub(c.Created) > p.Keep:
			drop(c, fmt.Sprintf("older than %s", days(p.Keep)))
		case c.Created.Sub(now) > 24*time.Hour:
			// Made while the clock was wrong (a day or more ahead): its age
			// can't be told, and it would never be let go.
			drop(c, "made while the clock was wrong")
		}
	}
	left := func() []config.UndoCopy {
		var out []config.UndoCopy
		for _, c := range mine {
			if !gone[c.ID] {
				out = append(out, c)
			}
		}
		return out
	}
	for l := left(); len(l) > p.MaxCopies; l = left() {
		i := 0
		for i < len(l) && held(l[i]) {
			i++
		}
		if i == len(l) {
			break
		}
		drop(l[i], fmt.Sprintf("more than %d copies", p.MaxCopies))
	}
	// Over the cap, or under the floor: let go of the oldest, but keep the
	// newest (a copy is what the space is for) and anything held. ABA can't
	// tell what each copy takes; each one let go frees what only it held.
	// The service prunes again at its next check, with fresh numbers: one
	// at a time is enough.
	if sp.Total > 0 {
		low := sp.Free*100 < sp.Total*int64(p.FloorPercent)
		over := sp.Known && sp.abaUsed()*100 > sp.Total*int64(p.CapPercent)
		if low || over {
			l := left()
			for i := 0; i+1 < len(l); i++ {
				if held(l[i]) {
					continue
				}
				why := fmt.Sprintf("ABA's copies took more than %d%% of the disk", p.CapPercent)
				if low {
					why = fmt.Sprintf("less than %d%% of the disk was free", p.FloorPercent)
				}
				drop(l[i], why)
				break
			}
		}
	}
	return drops
}

func days(d time.Duration) string {
	n := int(d.Round(time.Hour).Hours())
	switch {
	case n%24 == 0 && n == 24:
		return "a day"
	case n%24 == 0:
		return fmt.Sprintf("%d days", n/24)
	case n == 1:
		return "an hour"
	}
	return fmt.Sprintf("%d hours", n)
}

// Hold marks the copy a catch's restore would use on each disk (ABA's
// newest taken before "before", when it started) as held until until, for
// alertID: only that one, so catches can't pile held copies up. Pruning
// leaves held copies alone.
func Hold(copies []config.UndoCopy, before time.Time, alertID string, until time.Time) []config.UndoCopy {
	out := append([]config.UndoCopy(nil), copies...)
	pick := map[string]int{}
	for i, c := range out {
		if !c.Created.Before(before) {
			continue
		}
		if j, ok := pick[c.Volume]; !ok || c.Created.After(out[j].Created) {
			pick[c.Volume] = i
		}
	}
	for _, i := range pick {
		c := out[i]
		if until.After(c.Held) {
			out[i].Held = until
		}
		if !slices.Contains(c.HeldFor, alertID) {
			out[i].HeldFor = append(append([]string(nil), c.HeldFor...), alertID)
		}
	}
	return out
}

// Release lets go of the holds for alertID (its files were restored, or it
// was dealt with otherwise).
func Release(copies []config.UndoCopy, alertID string) []config.UndoCopy {
	out := append([]config.UndoCopy(nil), copies...)
	for i := range out {
		var keep []string
		for _, a := range out[i].HeldFor {
			if a != alertID {
				keep = append(keep, a)
			}
		}
		if len(keep) != len(out[i].HeldFor) {
			out[i].HeldFor = keep
			if len(keep) == 0 {
				out[i].Held = time.Time{}
			}
		}
	}
	return out
}
