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
	hashWait   = 4 * time.Second
	// maxHash: a bigger program isn't fingerprinted before the alert (a
	// padded stealer can be gigabytes): no trust rule pinned to a hash
	// matches it.
	maxHash = 512 << 20
	// maxVerify: a bigger file's signature isn't checked before the alert
	// (it's taken as unsigned).
	maxVerify = 512 << 20
	factsFor  = 2 * time.Minute // what's found is reused that long, per file identity
	// sideLoad*: listing what a program loaded and checking the DLLs from
	// its own folder, before its verdict.
	sideLoadList  = 300 * time.Millisecond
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

	selfOnce             sync.Once
	selfID, cliID        string
	selfSize, cliSize    int64
	selfHash, cliHashSum string
)

// within runs fn, giving up after d (a stuck system call is left to finish
// on its own). ok is false when it gave up.
func within(d time.Duration, fn func()) bool {
	done := make(chan struct{})
	go func() {
		defer func() {
			recover()
			close(done)
		}()
		fn()
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// cachedSized is cached, with the file's size.
func cachedSized(p string) (*fileFacts, int64, string) {
	f, key, skip := cached(p)
	if f == nil {
		return nil, 0, skip
	}
	parts := strings.Split(key, "|")
	var n int64
	for _, c := range parts[1] {
		n = n*10 + int64(c-'0')
	}
	return f, n, ""
}

// cached is what's known about the file at p now (nil: nothing, or it
// can't be reached safely: skip says why), and its key.
func cached(p string) (f *fileFacts, key, skip string) {
	id, size, mtime, skip := safefile.Stat(p)
	if skip != "" {
		return nil, "", skip
	}
	key = id + "|" + itoa(size) + "|" + itoa(mtime)
	factsMu.Lock()
	defer factsMu.Unlock()
	for k, e := range facts {
		if time.Since(e.at) > factsFor {
			delete(facts, k)
		}
	}
	if f = facts[key]; f == nil {
		f = &fileFacts{at: time.Now()}
		if len(facts) < 4096 {
			facts[key] = f
		}
	}
	return f, key, ""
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
	f, size, skip := cachedSized(p)
	switch {
	case f == nil:
		return provenance.Result{Error: "not checked: " + skip}
	case size > maxVerify:
		// Checking a signature means hashing the whole file: a program
		// padded to gigabytes isn't given the seconds that takes.
		return provenance.Result{Error: "not checked: too big to check before the alert"}
	}
	factsMu.Lock()
	if f.sig != nil {
		r := *f.sig
		factsMu.Unlock()
		return r
	}
	factsMu.Unlock()
	var r provenance.Result
	if !within(verifyWait, func() {
		lf := safefile.Look(p, safefile.Options{NoHash: true})
		if lf.Signature != nil {
			r = *lf.Signature
		} else {
			r = provenance.Result{Error: "not checked: " + lf.Skip}
		}
	}) {
		return provenance.Result{Error: "not checked: checking it took too long"}
	}
	if !strings.HasPrefix(r.Error, "not checked") {
		factsMu.Lock()
		f.sig = &r
		factsMu.Unlock()
	}
	return r
}

// hashFile is p's SHA-256 read safely within hashWait ("" otherwise, or
// when it's bigger than maxHash).
func (s *server) hashFile(p string) string {
	f, _, _ := cached(p)
	if f == nil {
		return ""
	}
	factsMu.Lock()
	if f.hash != "" {
		h := f.hash
		factsMu.Unlock()
		return h
	}
	factsMu.Unlock()
	var h string
	if !within(hashWait, func() {
		h = safefile.Look(p, safefile.Options{NoSignature: true, MaxHash: maxHash, Deadline: time.Now().Add(hashWait)}).SHA256
	}) {
		return ""
	}
	if h != "" {
		factsMu.Lock()
		f.hash = h
		factsMu.Unlock()
	}
	return h
}

// isSelf: the very file of the service or the installed CLI (by identity),
// or a copy of either (the same size, then the same SHA-256: `aba test`'s
// reader is a copy in Temp). A file of another size is never read, so a
// huge padded program costs nothing here; one that can't be looked at
// safely in time isn't ABA's.
func (s *server) isSelf(image string) bool {
	selfOnce.Do(func() {
		selfID, selfSize, _, _ = safefile.Stat(s.selfExe)
		cliID, cliSize, _, _ = safefile.Stat(s.cliExe)
		selfHash, cliHashSum = s.hashFile(s.selfExe), s.hashFile(s.cliExe)
	})
	id, size, _, skip := safefile.Stat(image)
	switch {
	case skip != "":
		return false
	case id != "" && (id == selfID || id == cliID):
		return true
	case size != selfSize && size != cliSize:
		return false
	}
	h := s.hashFile(image)
	return h != "" && (h == selfHash || h == cliHashSum)
}

// sideLoaded looks for a DLL loaded from the program's own folder (or
// below it) that isn't validly signed: DLL sideloading, a stealer riding
// inside a signed program started from a folder it controls. The DLLs are
// named by Windows (procinfo.Modules), not by the program's own list, and
// checked safely. It's used to judge the program, so what can't be told
// counts against it: unsure says why when the list couldn't be finished or
// a DLL from its folder couldn't be checked (held, behind a link, too slow).
func (s *server) sideLoaded(pid uint32, image string) (dll, unsure string) {
	dir := strings.ToLower(filepath.Dir(image)) + `\`
	if len(dir) < 4 {
		return "", ""
	}
	files, complete := procinfo.ModulesWithin(pid, sideLoadList)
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
