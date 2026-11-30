package undo

// The journal: every copy ABA makes, and every one it deletes or finds
// gone, one line each, appended to a file of its own next to ABA's state.
// ABA's state is the record; the journal is how a copy ABA made is still
// known as ABA's if the state ever loses it (a failed write, a restore of
// the state from elsewhere), so it's never left behind, taking room, and
// never mistaken for someone else's either way.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

type entry struct {
	Op string          `json:"op"` // made | deleted | gone
	C  config.UndoCopy `json:"copy"`
	At time.Time       `json:"at"`
}

var journalMu sync.Mutex

func journalFile() string { return filepath.Join(paths.DataDir(), "undo", "copies.log") }

// note appends to the journal (best effort: the state is the record).
func note(op string, c config.UndoCopy) {
	journalMu.Lock()
	defer journalMu.Unlock()
	p := journalFile()
	if os.MkdirAll(filepath.Dir(p), 0o700) != nil {
		return
	}
	if fi, err := os.Lstat(p); err == nil && !fi.Mode().IsRegular() {
		return
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	b, _ := json.Marshal(entry{Op: op, C: c, At: time.Now().UTC()})
	f.Write(append(b, '\n'))
}

// journaled is ABA's copies by the journal: made, and not deleted or gone
// since. It also compacts a long journal down to those.
func journaled() map[string]config.UndoCopy {
	journalMu.Lock()
	defer journalMu.Unlock()
	live := map[string]config.UndoCopy{}
	p := journalFile()
	if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() > 8<<20 {
		return live
	}
	f, err := os.Open(p)
	if err != nil {
		return live
	}
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		n++
		var e entry
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.C.ID == "" {
			continue
		}
		k := strings.ToLower(e.C.ID)
		if e.Op == "made" {
			live[k] = e.C
		} else {
			delete(live, k)
		}
	}
	f.Close()
	if n > 1000 {
		var b []byte
		for _, c := range live {
			j, _ := json.Marshal(entry{Op: "made", C: c, At: time.Now().UTC()})
			b = append(append(b, j...), '\n')
		}
		tmp := p + ".tmp"
		if os.WriteFile(tmp, b, 0o600) == nil {
			os.Rename(tmp, p)
		}
	}
	return live
}

// Reconcile puts back on ABA's record any copy the journal says is ABA's,
// that the state lost and the system still has. It returns their IDs.
func Reconcile(sys System) []string {
	live := journaled()
	if len(live) == 0 {
		return nil
	}
	st, err := config.LoadState()
	if err != nil {
		return nil
	}
	if st.Undo != nil {
		for _, c := range st.Undo.Copies {
			delete(live, strings.ToLower(c.ID))
		}
	}
	if len(live) == 0 {
		return nil
	}
	exists := map[string]bool{}
	listed := map[string]bool{}
	for _, c := range live {
		if listed[c.Volume] {
			continue
		}
		listed[c.Volume] = true
		cs, err := sys.List(c.Volume)
		if err != nil {
			return nil
		}
		for _, x := range cs {
			exists[strings.ToLower(x.ID)] = true
		}
	}
	var back []config.UndoCopy
	for k, c := range live {
		if exists[k] {
			back = append(back, c)
		} else {
			note("gone", c)
		}
	}
	if len(back) == 0 {
		return nil
	}
	var ids []string
	update(func(u *config.UndoState) {
		for _, c := range back {
			dup := false
			for _, x := range u.Copies {
				dup = dup || strings.EqualFold(x.ID, c.ID)
			}
			if !dup {
				u.Copies = append(u.Copies, c)
				ids = append(ids, c.ID)
			}
		}
	})
	if len(ids) > 0 {
		Logf("ransomware undo: back on ABA's record (from its journal): %s", strings.Join(ids, ", "))
	}
	return ids
}
