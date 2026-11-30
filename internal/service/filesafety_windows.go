package service

// The caught program's own files, looked at before the alert (to judge it)
// on Windows: its signature, its fingerprint (for trust rules pinned to
// one file, and to know ABA's own program), the DLLs it loaded from its
// own folder. They're the program's choice, so they're looked at the way
// package safefile does (no links followed, nothing on another computer,
// never waiting on an oplock it holds) and every look is bounded in time.
// What can't be looked at is never trusted for it: a fingerprint that
// couldn't be read matches no rule, a file that couldn't be read isn't
// ABA's own. A signature the program kept ABA from checking (holding the
// file, a link, a stream) counts as none; one that couldn't be checked for
// a reason it had no hand in (too slow, ABA too busy) is Unknown, and only
// a slow one can earn an administrator's program a pass (see engine).
// One look per file at a time (see once).

import (
	"fmt"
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
	// baitStatWait: asking a file's identity on the event loop (is this
	// path a bait under another name?).
	baitStatWait = 500 * time.Millisecond
	hashWait     = 4 * time.Second
	// maxHash: a bigger program isn't fingerprinted before the alert (a
	// padded stealer can be gigabytes): no trust rule pinned to a hash
	// matches it.
	maxHash = 512 << 20
	// maxVerify: a bigger file's signature isn't checked before the alert
	// (that reads all of it: 1.5 GB took a second on a warm cache): it's
	// Unknown (provenance.UncheckedBig), not unsigned. A DLL that big next
	// to a signed program was padded to be (no genuine one comes near):
	// that's held against it.
	maxVerify = 512 << 20
	factsFor  = 2 * time.Minute // what's found is kept that long, per file state (safefile.Stamp.Key)
	// sideLoadCheck: listing a program's DLLs and checking the ones from its
	// own folder, all of it, before its verdict (it's frozen by then).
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

// statOf is safefile.Stat, bounded, one at a time per path.
func statOf(p string) (safefile.Stamp, string) { return statWithin(p, statWait) }

// statWithin is statOf within d.
func statWithin(p string, d time.Duration) (safefile.Stamp, string) {
	type res struct {
		st   safefile.Stamp
		skip string
	}
	r, skip := once("stat|"+strings.ToLower(p), d, func() res {
		st, skip := safefile.Stat(p)
		return res{st, skip}
	})
	if skip != "" {
		return safefile.Stamp{}, skip
	}
	return r.st, r.skip
}

// cached is what's known about the file in the state st describes; nil
// when nothing can be kept for it (see safefile.Stamp.Key).
func cached(st safefile.Stamp) *fileFacts {
	key := st.Key()
	if key == "" {
		return nil
	}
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

// verifyFile checks p's signature safely, within verifyWait.
func (s *server) verifyFile(p string) provenance.Result {
	r, _ := s.verifyWithin(p, verifyWait)
	return r
}

// verifyWithin is verifyFile within d, with the state of the file it's
// about (empty if that couldn't be had).
func (s *server) verifyWithin(p string, d time.Duration) (provenance.Result, safefile.Stamp) {
	st, skip := statOf(p)
	if skip != "" {
		return safefile.Unchecked(skip), st
	}
	if st.Size > maxVerify {
		return provenance.Result{Unknown: true, Unchecked: provenance.UncheckedBig, Error: "not checked: too big to check before the alert"}, st
	}
	f := cached(st)
	if f != nil {
		factsMu.Lock()
		if f.sig != nil {
			r := *f.sig
			factsMu.Unlock()
			return r, st
		}
		factsMu.Unlock()
	}
	lf, skip := once("sig|"+st.Ident()+"|"+strings.ToLower(p), d, func() safefile.Facts { return safefile.Look(p, safefile.Options{NoHash: true}) })
	switch {
	case skip != "":
		return safefile.Unchecked(skip), st
	case lf.Missing:
		return safefile.Unchecked(safefile.SkipGone), st
	case lf.Signature == nil:
		return safefile.Unchecked(lf.Skip), st
	}
	r := *lf.Signature
	// (Only for the very file that was looked at: one changed in between
	// gets its result, not the cache's entry.)
	if f != nil && lf.Stamp() == st {
		factsMu.Lock()
		f.sig = &r
		factsMu.Unlock()
	}
	return r, st
}

// lookHash reads p (in the state st) safely within hashWait: its SHA-256
// ("" if it can't, or it's bigger than maxHash), and the state of what was
// read.
func lookHash(p string, st safefile.Stamp) safefile.Facts {
	lf, _ := once("hash|"+st.Ident()+"|"+strings.ToLower(p), hashWait, func() safefile.Facts {
		return safefile.Look(p, safefile.Options{NoSignature: true, MaxHash: maxHash, Deadline: time.Now().Add(hashWait)})
	})
	return lf
}

// hashFile is p's SHA-256 (for trust rules pinned to one file), kept per
// file state.
func (s *server) hashFile(p string) string {
	st, skip := statOf(p)
	if skip != "" {
		return ""
	}
	f := cached(st)
	if f != nil {
		factsMu.Lock()
		if f.hash != "" {
			h := f.hash
			factsMu.Unlock()
			return h
		}
		factsMu.Unlock()
	}
	lf := lookHash(p, st)
	if lf.Stamp() != st {
		return "" // (changed meanwhile: not the file the rule would be matched against)
	}
	if f != nil && lf.SHA256 != "" {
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
		a, _ := statOf(s.selfExe)
		b, _ := statOf(s.cliExe)
		ha, hb := lookHash(s.selfExe, a).SHA256, lookHash(s.cliExe, b).SHA256
		self.selfID, self.cliID, self.selfSize, self.cliSize, self.selfHash, self.cliHash = a.ID, b.ID, a.Size, b.Size, ha, hb
		self.known = a.ID != "" && ha != "" && (s.cliExe == "" || (b.ID != "" && hb != ""))
	}
	return self.selfID, self.cliID, self.selfSize, self.cliSize, self.selfHash, self.cliHash
}

// isSelf: the very file of the service or the installed CLI (by identity),
// or a copy of either (the same size, then the same SHA-256: `aba test`'s
// reader is a copy in Temp). A file of another size is never read, so a
// huge padded program costs nothing here; one that can't be looked at
// safely in time isn't ABA's. Never kept: a copy could be rewritten in
// place (reading a file of ABA's size is quick).
func (s *server) isSelf(image string) bool {
	selfID, cliID, selfSize, cliSize, selfHash, cliHash := s.ownFiles()
	st, skip := statOf(image)
	switch {
	case skip != "":
		return false
	case st.ID != "" && (st.ID == selfID || st.ID == cliID):
		return true
	case st.Size != selfSize && st.Size != cliSize:
		return false
	}
	lf := lookHash(image, st)
	return lf.SHA256 != "" && lf.ID == st.ID && (lf.SHA256 == selfHash || lf.SHA256 == cliHash)
}

// sideLoaded looks for a DLL loaded from the program's own folder (or
// below it) that nothing vouches for: DLL sideloading, a stealer riding
// inside a signed program started from a folder it controls. The DLLs are
// named by Windows (procinfo.Modules), not by the program's own list, and
// checked safely, every one of them, within sideLoadCheck in all.
//
// dll is the first one held against it, why says why: not signed, a
// signature that doesn't check out, or one the program kept ABA from
// checking (held, a link, a stream, gone, padded too big to check in
// time). unsure says what couldn't be told for reasons it had no hand in
// (a slow check, ABA too busy, a list it couldn't finish): that's said,
// not held against it (a genuine app on a slow PC reading its own decoy).
func (s *server) sideLoaded(pid uint32, image string) (dll, why, unsure string) {
	dir := strings.ToLower(filepath.Dir(image)) + `\`
	if len(dir) < 4 {
		return "", "", ""
	}
	until := time.Now().Add(sideLoadCheck)
	files, complete := procinfo.ModulesWithin(pid, sideLoadCheck*2/3)
	return judgeDLLs(files, complete, image, until, s.verifyWithin)
}

// judgeDLLs is sideLoaded's verdict on files (what the program had
// loaded; complete: all of it), checking each from image's folder with
// verify until then.
func judgeDLLs(files []string, complete bool, image string, until time.Time,
	verify func(p string, d time.Duration) (provenance.Result, safefile.Stamp)) (dll, why, unsure string) {
	dir := strings.ToLower(filepath.Dir(image)) + `\`
	var unsures []string
	for _, f := range files {
		if !strings.HasPrefix(strings.ToLower(f), dir) || paths.Same(f, image) {
			continue
		}
		left := time.Until(until)
		if left <= 0 {
			unsures = append(unsures, "it ran out of time checking the DLLs it loaded from its own folder")
			break
		}
		r, st := verify(f, min(left, verifyWait))
		switch {
		case r.Valid:
		case !r.Unknown:
			return f, dllWhy(r), ""
		case r.Unchecked == provenance.UncheckedBig:
			return f, fmt.Sprintf("it's padded to %d MB, too big to check before the alert", st.Size>>20), ""
		default:
			if len(unsures) < 3 {
				unsures = append(unsures, "it couldn't check "+filepath.Base(f)+" ("+strings.TrimPrefix(r.Error, "not checked: ")+")")
			}
		}
	}
	if !complete {
		unsures = append(unsures, "it couldn't finish listing what it had loaded")
	}
	return "", "", strings.Join(unsures, "; ")
}

// dllWhy says why a DLL's signature r is held against it.
func dllWhy(r provenance.Result) string {
	switch {
	case r.Signed:
		return "its signature doesn't check out"
	case strings.HasPrefix(r.Error, "not checked: "):
		return "ABA couldn't check it: " + strings.TrimPrefix(r.Error, "not checked: ")
	}
	return "it isn't signed"
}
