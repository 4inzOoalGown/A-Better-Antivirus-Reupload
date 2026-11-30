package service

// The caught program's own files, looked at before the alert (to judge it)
// on Windows: its signature, its fingerprint (for trust rules pinned to
// one file, and to know ABA's own program), the DLLs it loaded from its
// own folder. They're the program's choice, so they're looked at the way
// package safefile does (no links followed, nothing on another computer,
// never waiting on an oplock it holds) and every look is bounded in time.
// What can't be looked at in time is never trusted for it: a signature
// that couldn't be checked is no signature, a fingerprint that couldn't be
// read matches no rule, a file that couldn't be read isn't ABA's own, and
// a DLL that couldn't be checked counts as the stealer's (sideLoaded).

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

const (
	verifyWait = 5 * time.Second
	statWait   = 2 * time.Second
	hashWait   = 4 * time.Second
	// maxHash: a bigger program isn't fingerprinted before the alert (a
	// padded stealer can be gigabytes): no trust rule pinned to a hash
	// matches it.
	maxHash = 512 << 20
	// maxVerify: a bigger file's signature isn't checked before the alert
	// (it's taken as unsigned).
	maxVerify = 512 << 20
	factsFor  = 2 * time.Minute // what's found is reused that long, per file identity
	// sideLoadCheck: checking the DLLs from a program's own folder, before
	// its verdict (it's frozen by then; listing them takes procinfo's usual
	// bound).
	sideLoadCheck = 3 * time.Second
)

type fileFacts struct {
	sig  *provenance.Result
	hash string
	at   time.Time
}

var (
	factsMu sync.Mutex
	facts   = map[string]*fileFacts{}
)

// stat is a file's identity, size and change time (or why it couldn't be
// reached safely).
type stat struct {
	id            string
	size, changed int64
	skip          string
}

// statOf is safefile.Stat, bounded.
func statOf(p string) stat {
	v, ok := safefile.Bounded(statWait, func() stat {
		id, size, changed, skip := safefile.Stat(p)
		return stat{id, size, changed, skip}
	})
	if !ok {
		return stat{skip: "looking at it took too long"}
	}
	return v
}

// cached is what's known about the file st describes (its identity, size
// and change time: the change time can't be set back, so a file rewritten
// in place gets a new entry).
func cached(st stat) *fileFacts {
	key := st.id + "|" + itoa(st.size) + "|" + itoa(st.changed)
	factsMu.Lock()
	defer factsMu.Unlock()
	for k, e := range facts {
		if time.Since(e.at) > factsFor {
			delete(facts, k)
		}
	}
	f := facts[key]
	if f == nil {
		f = &fileFacts{at: time.Now()}
		if len(facts) < 4096 {
			facts[key] = f
		}
	}
	return f
}

func itoa(n int64) string {
	const d = "0123456789"
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{d[n%10]}, b...)
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

// verifyFile checks p's signature safely, within verifyWait.
func (s *server) verifyFile(p string) provenance.Result {
	st := statOf(p)
	switch {
	case st.skip != "":
		return provenance.Result{Unknown: true, Error: "not checked: " + st.skip}
	case st.size > maxVerify:
		// Checking a signature means hashing the whole file: a program
		// padded to gigabytes isn't given the seconds that takes.
		return provenance.Result{Error: "not checked: too big to check before the alert"}
	}
	f := cached(st)
	factsMu.Lock()
	if f.sig != nil {
		r := *f.sig
		factsMu.Unlock()
		return r
	}
	factsMu.Unlock()
	lf, ok := safefile.Bounded(verifyWait, func() safefile.Facts { return safefile.Look(p, safefile.Options{NoHash: true}) })
	switch {
	case !ok:
		return provenance.Result{Unknown: true, Error: "not checked: checking it took too long"}
	case lf.Signature == nil:
		return provenance.Result{Unknown: true, Error: "not checked: " + lf.Skip}
	}
	r := *lf.Signature
	// (Only for the very file that was looked at: one swapped in between
	// gets its result, not the cache's entry.)
	if lf.ID == st.id && lf.Size == st.size {
		factsMu.Lock()
		f.sig = &r
		factsMu.Unlock()
	}
	return r
}

// lookHash reads p's SHA-256 safely within hashWait ("" if it can't, or
// it's bigger than maxHash), and the identity and size of what was read.
func lookHash(p string) safefile.Facts {
	lf, _ := safefile.Bounded(hashWait, func() safefile.Facts {
		return safefile.Look(p, safefile.Options{NoSignature: true, MaxHash: maxHash, Deadline: time.Now().Add(hashWait)})
	})
	return lf
}

// hashFile is p's SHA-256 (for trust rules pinned to one file), cached per
// identity, size and change time.
func (s *server) hashFile(p string) string {
	st := statOf(p)
	if st.skip != "" {
		return ""
	}
	f := cached(st)
	factsMu.Lock()
	if f.hash != "" {
		h := f.hash
		factsMu.Unlock()
		return h
	}
	factsMu.Unlock()
	lf := lookHash(p)
	if lf.SHA256 != "" && lf.ID == st.id && lf.Size == st.size {
		factsMu.Lock()
		f.hash = lf.SHA256
		factsMu.Unlock()
	}
	return lf.SHA256
}

// self is what ABA's own programs are: learnt once it could be (a first
// try that fails is tried again next time).
var self struct {
	sync.Mutex
	of                string // which files (selfExe|cliExe) it's about
	known             bool
	selfID, cliID     string
	selfSize, cliSize int64
	selfHash, cliHash string
}

func (s *server) ownFiles() (selfID, cliID string, selfSize, cliSize int64, selfHash, cliHash string) {
	self.Lock()
	defer self.Unlock()
	if of := s.selfExe + "|" + s.cliExe; self.of != of {
		self.of, self.known = of, false
	}
	if !self.known {
		a, b := statOf(s.selfExe), statOf(s.cliExe)
		ha, hb := lookHash(s.selfExe).SHA256, lookHash(s.cliExe).SHA256
		self.selfID, self.cliID, self.selfSize, self.cliSize, self.selfHash, self.cliHash = a.id, b.id, a.size, b.size, ha, hb
		self.known = a.id != "" && ha != "" && (s.cliExe == "" || (b.id != "" && hb != ""))
	}
	return self.selfID, self.cliID, self.selfSize, self.cliSize, self.selfHash, self.cliHash
}

// isSelf: the very file of the service or the installed CLI (by identity),
// or a copy of either (the same size, then the same SHA-256: `aba test`'s
// reader is a copy in Temp). A file of another size is never read, so a
// huge padded program costs nothing here; one that can't be looked at
// safely in time isn't ABA's. Never cached: a copy could be rewritten in
// place and its times put back (reading a file of ABA's size is quick).
func (s *server) isSelf(image string) bool {
	selfID, cliID, selfSize, cliSize, selfHash, cliHash := s.ownFiles()
	st := statOf(image)
	switch {
	case st.skip != "":
		return false
	case st.id != "" && (st.id == selfID || st.id == cliID):
		return true
	case st.size != selfSize && st.size != cliSize:
		return false
	}
	lf := lookHash(image)
	return lf.SHA256 != "" && lf.ID == st.id && (lf.SHA256 == selfHash || lf.SHA256 == cliHash)
}

// sideLoaded looks for a DLL loaded from the program's own folder (or
// below it) that isn't validly signed: DLL sideloading, a stealer riding
// inside a signed program started from a folder it controls. The DLLs are
// named by Windows (procinfo.Modules), not by the program's own list, and
// checked safely. unsure says why ABA couldn't tell (the list unfinished, a
// DLL from its folder held, behind a link, too slow): that's said, not held
// against it (a genuine app on a slow PC); only an unsigned DLL is.
func (s *server) sideLoaded(pid uint32, image string) (dll, unsure string) {
	dir := strings.ToLower(filepath.Dir(image)) + `\`
	if len(dir) < 4 {
		return "", ""
	}
	files, complete := procinfo.Modules(pid)
	until := time.Now().Add(sideLoadCheck)
	for _, f := range files {
		if !strings.HasPrefix(strings.ToLower(f), dir) || paths.Same(f, image) {
			continue
		}
		if time.Now().After(until) {
			return "", "ABA ran out of time checking the DLLs it loaded from its own folder"
		}
		r := s.verifyFile(f)
		switch {
		case r.Valid:
		case strings.HasPrefix(r.Error, "not checked: "):
			return f, "ABA couldn't check " + filepath.Base(f) + " (" + strings.TrimPrefix(r.Error, "not checked: ") + ")"
		default:
			return f, ""
		}
	}
	if !complete {
		return "", "ABA couldn't finish listing what it had loaded"
	}
	return "", ""
}
