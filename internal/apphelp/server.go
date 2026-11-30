//go:build linux || darwin

package apphelp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/tour"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// ticketLife is how long a ticket waits for the app it was made for.
const ticketLife = 2 * time.Minute

// Server is the service's side: run by the service (root), never by anyone
// else.
type Server struct {
	Socket  string        // where it listens (SocketPath)
	Grants  string        // where grants are kept (root only)
	AppExe  func() string // the installed app's program: only it gets a grant
	CLI     string        // the installed CLI, which every action runs
	Version string        // the service's
	Logf    func(string, ...any)

	// For tests; nil is the real thing.
	PeerOf      func(*net.UnixConn) (Peer, error)
	Alive       func(pid int, start uint64) bool
	SameProgram func(exe, want string) bool
	Data        func(op string, r Request) (any, error)
	Exists      *appapi.Exists
	Start       func(kind string, inv appapi.Invocation, done func()) (*os.File, error)
	Reveal      func() appapi.Result
	Now         func() time.Time
	Tour        *TourFiles
	// WhatsNew is the "What's new" card's items for this version (the welcome
	// tour owed or not) and WhatsNewSeen remembers what the card showed.
	WhatsNew     func(version string, welcome bool) []whatsnew.Item
	WhatsNewSeen func(ids []string) error

	slotMu                           sync.Mutex
	rootOpen, grantedOpen, otherOpen int
	perUID                           map[uint32]int

	mu      sync.Mutex
	grants  map[string]*grant
	pending map[uint32][]string
	shown   map[string]bool
	busy    atomic.Bool
	loaded  bool
}

// grant is a ticket's: who it's for, and once used, the process it's
// bound to.
type grant struct {
	UID    uint32    `json:"uid"`
	Minted time.Time `json:"minted"`
	PID    int       `json:"pid,omitempty"`
	Start  uint64    `json:"start,omitempty"`
}

func (s *Server) logf(f string, a ...any) {
	if s.Logf != nil {
		s.Logf(f, a...)
	}
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) alive(pid int, start uint64) bool {
	if s.Alive != nil {
		return s.Alive(pid, start)
	}
	got, err := procStart(pid)
	return err == nil && got == start
}

// Listen makes the socket: in a folder only root may write to, anyone may
// connect (what they may ask is decided per connection).
func (s *Server) Listen() (*net.UnixListener, error) {
	s.load()
	dir := filepath.Dir(s.Socket)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%s isn't a folder", dir)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(dir, 0, 0); err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return nil, err
	}
	if fi, err := os.Lstat(s.Socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s is there and isn't a socket", s.Socket)
		}
		os.Remove(s.Socket) // the last run's
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.Socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(true)
	if err := os.Chmod(s.Socket, 0o666); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Serve answers on ln until ctx ends.
func (s *Server) Serve(ctx context.Context, ln *net.UnixListener) error {
	go func() { <-ctx.Done(); ln.Close() }()
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.mu.Lock()
				if s.prune() {
					s.save()
				}
				s.mu.Unlock()
			}
		}
	}()
	peerOf := s.PeerOf
	if peerOf == nil {
		peerOf = peerOf0
	}
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(100 * time.Millisecond)
			continue
		}
		p, err := peerOf(c)
		if err != nil {
			c.Close()
			continue
		}
		release, ok := s.admit(p)
		if !ok {
			c.Close() // that account has enough open already
			continue
		}
		go func() {
			defer func() {
				release()
				if r := recover(); r != nil {
					s.logf("app helper: panic: %v", r)
				}
			}()
			s.handle(c, p)
		}()
	}
}

// How many connections may be open at once: anyone may connect, so each
// account has a few of its own and none can use up root's or the app's.
const (
	rootSlots    = 8  // root: `aba app grant`
	grantedSlots = 16 // the app
	otherSlots   = 16 // everyone else, together…
	perUIDSlots  = 4  // …and each account on its own
)

// admit reserves a slot for p, or says there's none.
func (s *Server) admit(p Peer) (release func(), ok bool) {
	// The app (bound to a grant, or the installed app's program, about to
	// present its ticket) has slots of its own: a slot is no permission.
	granted := p.UID != 0 && (s.bound(p) || s.isApp(p))
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	if s.perUID == nil {
		s.perUID = map[uint32]int{}
	}
	switch {
	case p.UID == 0:
		if s.rootOpen >= rootSlots {
			return nil, false
		}
		s.rootOpen++
		return func() { s.slotMu.Lock(); s.rootOpen--; s.slotMu.Unlock() }, true
	case granted:
		if s.grantedOpen >= grantedSlots {
			return nil, false
		}
		s.grantedOpen++
		return func() { s.slotMu.Lock(); s.grantedOpen--; s.slotMu.Unlock() }, true
	}
	if s.otherOpen >= otherSlots || s.perUID[p.UID] >= perUIDSlots {
		return nil, false
	}
	s.otherOpen++
	s.perUID[p.UID]++
	return func() {
		s.slotMu.Lock()
		s.otherOpen--
		if s.perUID[p.UID]--; s.perUID[p.UID] <= 0 {
			delete(s.perUID, p.UID)
		}
		s.slotMu.Unlock()
	}, true
}

func (s *Server) isApp(p Peer) bool {
	same := s.SameProgram
	if same == nil {
		same = sameProgram
	}
	return s.AppExe != nil && same(p.Exe, s.AppExe())
}

// bound reports whether p is the process a grant is bound to.
func (s *Server) bound(p Peer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	for _, g := range s.grants {
		if g.PID != 0 && g.PID == p.PID && g.Start == p.Start && g.UID == p.UID {
			return true
		}
	}
	return false
}

func (s *Server) handle(c *net.UnixConn, p Peer) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Minute))
	// The request comes at once (the app has it ready): no waiting for it.
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReaderSize(io.LimitReader(c, maxRequest), 4096).ReadBytes('\n')
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		reply(c, Response{Error: "no request"})
		return
	}
	var r Request
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		reply(c, Response{Error: "not a request", Refused: true})
		return
	}
	s.answer(c, p, r)
}

var peerOf0 = peerOf

func reply(c *net.UnixConn, r Response) {
	b, _ := json.Marshal(r)
	c.Write(b)
}

func result(c *net.UnixConn, v any, err error) {
	if err != nil {
		reply(c, Response{Error: err.Error()})
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		reply(c, Response{Error: err.Error()})
		return
	}
	reply(c, Response{OK: true, Result: b})
}

var errNoGrant = errors.New("this needs administrator rights: use Open ABA")

func (s *Server) answer(c *net.UnixConn, p Peer, r Request) {
	full := s.authorize(p, r.Ticket)
	switch r.Op {
	case OpMint:
		if p.UID != 0 || r.UID == nil {
			reply(c, Response{Error: "only root makes tickets", Refused: true})
			return
		}
		result(c, Minted{Ticket: s.Mint(*r.UID)}, nil)
		return
	case OpInfo:
		in := Info{Full: full, Version: s.Version, Tour: []string{}, WhatsNew: []whatsnew.Item{}}
		if full {
			if left := s.tour().Left(); len(left) > 0 {
				in.Tour, in.Welcome = left, !s.tour().Welcomed()
			}
			news := s.WhatsNew
			if news == nil {
				news = realWhatsNew
			}
			if items := news(s.Version, in.Welcome); items != nil {
				in.WhatsNew = items
			}
		}
		result(c, in, nil)
		return
	case OpLocked:
		id := r.ID
		if !appapi.ValidAlertID(id) {
			id = ""
		}
		result(c, appapi.LoadLocked(s.Version, id), nil)
		return
	}
	if !full {
		reply(c, Response{Error: errNoGrant.Error(), Refused: true})
		return
	}
	switch r.Op {
	case OpSnapshot, OpAlert, OpHistory, OpBaits, OpSettings, OpCatalog, OpTrusted:
		data := s.Data
		if data == nil {
			data = loadData
		}
		v, err := data(r.Op, r)
		result(c, v, err)
	case OpAct:
		s.act(c, p, r)
	case OpPending:
		result(c, s.takePending(p.UID), nil)
	case OpShown:
		if appapi.ValidAlertID(r.ID) {
			s.mu.Lock()
			if s.shown == nil {
				s.shown = map[string]bool{}
			}
			s.shown[shownKey(p.UID, r.ID)] = true
			s.mu.Unlock()
		}
		result(c, true, nil)
	case OpWelcomeDone:
		s.seenAll()
		result(c, s.tour().MarkWelcomed() == nil, nil)
	case OpWhatsNewSeen:
		if len(r.IDs) > 64 {
			reply(c, Response{Error: "too many", Refused: true})
			return
		}
		result(c, s.whatsNewSeen(r.IDs) == nil, nil)
	case OpSetupLeft:
		s.seenAll()
		if s.tour().MarkWelcomed() != nil {
			result(c, false, nil)
			return
		}
		result(c, s.tour().Write(stillOwed(s.tour().Left(), r.Left)) == nil, nil)
	default:
		reply(c, Response{Error: fmt.Sprintf("no such request %q", r.Op), Refused: true})
	}
}

// act checks one of appapi's actions, as the Windows app's bridge does,
// starts the CLI for it, and hands its output to the app.
func (s *Server) act(c *net.UnixConn, p Peer, r Request) {
	if r.Kind == appapi.ActPhoneReveal {
		reveal := s.Reveal
		if reveal == nil {
			reveal = func() appapi.Result {
				a := &appapi.Actor{Secrets: config.LoadSecrets}
				return a.Act(appapi.ActPhoneReveal, r.ID, r.Arg)
			}
		}
		res := reveal()
		out := Reveal{OK: res.OK, Message: res.Message}
		if res.Private != nil {
			out.Title, out.Text = res.Private.Title, res.Private.Text
		}
		result(c, out, nil)
		return
	}
	ex := appapi.DiskExists
	if s.Exists != nil {
		ex = *s.Exists
	}
	inv, err := appapi.Prepare(r.Kind, r.ID, r.Arg, ex)
	if err != nil {
		reply(c, Response{Error: err.Error(), Refused: true})
		return
	}
	if !s.claim(busyGrace) {
		reply(c, Response{Error: "ABA is still busy with the last thing you asked. Try again in a moment.", Refused: true})
		return
	}
	start := s.Start
	if start == nil {
		start = s.startCLI
	}
	s.logf("app: %s (asked by uid %d, pid %d)", r.Kind, p.UID, p.PID)
	out, err := start(r.Kind, inv, func() { s.busy.Store(false) })
	if err != nil {
		s.busy.Store(false)
		reply(c, Response{Error: "ABA couldn't start that: " + err.Error()})
		return
	}
	defer out.Close()
	b, _ := json.Marshal(Response{OK: true, Stream: true})
	if err := writeWithFile(c, b, out); err != nil {
		s.logf("app: handing over the output of %s: %v", r.Kind, err)
	}
}

// busyGrace is how long a new action waits for the one before it to be
// done. The app reads the CLI's output to its end and may ask for the next
// action at once (the welcome tour does), a moment before the service has
// seen the CLI exit and cleared busy; a real overlap still gets refused.
const busyGrace = 2 * time.Second

// claim takes the one action slot, waiting up to d for it to come free.
func (s *Server) claim(d time.Duration) bool {
	end := time.Now().Add(d)
	for !s.busy.CompareAndSwap(false, true) {
		if time.Now().After(end) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

// outlives: actions that stop or remove the service. They're started
// outside its lifetime, and their output still reaches the app.
func outlives(kind string) bool {
	switch kind {
	case appapi.ActUpdate, appapi.ActUninstall, appapi.ActDoctorFix:
		return true
	}
	return false
}

// startCLI runs the installed CLI with inv (as root: the service's own
// rights), its output to a pipe whose read end it returns.
func (s *Server) startCLI(kind string, inv appapi.Invocation, done func()) (*os.File, error) {
	if !filepath.IsAbs(s.CLI) {
		return nil, errors.New("where the CLI is isn't known")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(s.CLI, inv.Args...)
	cmd.Dir = "/"
	cmd.Stdout = w
	if inv.Stdin != nil {
		cmd.Stdin = bytes.NewReader(inv.Stdin) // a pipe: secrets never touch the disk
	}
	long := outlives(kind)
	if long {
		outlive(cmd)
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return nil, err
	}
	w.Close()
	go func() {
		defer done()
		if long {
			cmd.Wait()
			return
		}
		t := time.AfterFunc(20*time.Minute, func() { cmd.Process.Kill() })
		cmd.Wait()
		t.Stop()
	}()
	return r, nil
}

// loadData is the read models, fresh from the files.
func loadData(op string, r Request) (any, error) {
	src, err := appapi.Load(versionOf())
	if err != nil {
		return nil, err
	}
	switch op {
	case OpSnapshot:
		return src.Snapshot(), nil
	case OpAlert:
		a, err := appapi.LoadAlert(r.ID)
		if err != nil {
			return nil, err
		}
		return src.Alert(a), nil
	case OpHistory:
		return src.History(), nil
	case OpBaits:
		return src.Baits(), nil
	case OpSettings:
		return src.Settings(), nil
	case OpCatalog:
		src.LoadPlan()
		return src.Catalog(), nil
	case OpTrusted:
		return src.Trusted(), nil
	}
	return nil, fmt.Errorf("no such data %q", op)
}

// versionOf: the read models say the running service's version ("dev" makes
// appapi take it from the state file).
var versionOf = func() string { return "dev" }

// ---- grants ----

// Mint makes a ticket for uid (root's side: the service on a catch, or
// OpMint from root).
func (s *Server) Mint(uid uint32) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	t := newTicket()
	s.grants[ticketKey(t)] = &grant{UID: uid, Minted: s.now()}
	s.prune()
	s.save()
	return t
}

// authorize reports whether p may use ticket: the first app process of the
// ticket's person that presents it, within ticketLife, gets it for itself.
func (s *Server) authorize(p Peer, ticket string) bool {
	if !ValidTicket(ticket) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	k := ticketKey(ticket)
	g := s.grants[k]
	if g == nil || g.UID != p.UID || p.PID <= 0 || p.Start == 0 {
		return false
	}
	if g.PID != 0 {
		return g.PID == p.PID && g.Start == p.Start
	}
	if s.now().Sub(g.Minted) > ticketLife {
		delete(s.grants, k)
		s.save()
		return false
	}
	same := s.SameProgram
	if same == nil {
		same = sameProgram
	}
	want := ""
	if s.AppExe != nil {
		want = s.AppExe()
	}
	if !same(p.Exe, want) {
		s.logf("app: a ticket for uid %d was shown by %s (pid %d), not the app: refused", p.UID, p.Exe, p.PID)
		return false
	}
	g.PID, g.Start = p.PID, p.Start
	s.save()
	return true
}

// prune drops tickets nobody used in time and grants whose process ended.
// It reports whether anything went. (s.mu held.)
func (s *Server) prune() bool {
	changed := false
	for k, g := range s.grants {
		if (g.PID == 0 && s.now().Sub(g.Minted) > ticketLife) || (g.PID != 0 && !s.alive(g.PID, g.Start)) {
			delete(s.grants, k)
			changed = true
		}
	}
	return changed
}

// HasApp reports whether uid has the app open with a grant now.
func (s *Server) HasApp(uid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	for _, g := range s.grants {
		if g.UID == uid && g.PID != 0 && s.alive(g.PID, g.Start) {
			return true
		}
	}
	return false
}

// Open asks uid's open app to show alert id. It reports whether there is one.
func (s *Server) Open(uid uint32, id string) bool {
	if !s.HasApp(uid) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = map[uint32][]string{}
	}
	if !slices.Contains(s.pending[uid], id) {
		s.pending[uid] = append(s.pending[uid], id)
	}
	return true
}

func (s *Server) takePending(uid uint32) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.pending[uid]
	if len(q) == 0 {
		return ""
	}
	id := q[0]
	s.pending[uid] = q[1:]
	return id
}

func shownKey(uid uint32, id string) string { return fmt.Sprintf("%d/%s", uid, id) }

// Shown reports (once) whether uid's app said it showed alert id.
func (s *Server) Shown(uid uint32, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := shownKey(uid, id)
	if s.shown[k] {
		delete(s.shown, k)
		return true
	}
	return false
}

// Forget drops what was said about alert id for uid (before opening it again).
func (s *Server) Forget(uid uint32, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.shown, shownKey(uid, id))
}

// load reads the grants file once (s.mu held, or before serving).
func (s *Server) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	s.grants = map[string]*grant{}
	if s.Grants == "" {
		return
	}
	b, err := os.ReadFile(s.Grants)
	if err != nil {
		return
	}
	var m map[string]*grant
	if json.Unmarshal(b, &m) == nil {
		for k, g := range m {
			if g != nil && len(k) == 64 {
				s.grants[k] = g
			}
		}
	}
	if s.prune() {
		s.save()
	}
}

func (s *Server) save() {
	if s.Grants == "" {
		return
	}
	b, _ := json.Marshal(s.grants)
	os.MkdirAll(filepath.Dir(s.Grants), 0o700)
	tmp := s.Grants + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		s.logf("app: keeping grants: %v", err)
		return
	}
	os.Rename(tmp, s.Grants)
}

// ---- the welcome tour (as cmd/aba-app's welcome.go on Windows) ----

// TourFiles is where the tour's state is (tests point it elsewhere).
type TourFiles struct {
	Left         func() []string
	Write        func([]string) error
	Welcomed     func() bool
	MarkWelcomed func() error
}

var realTour = &TourFiles{
	Left:  tour.Left,
	Write: tour.Write,
	// The welcome tour comes up by itself once per install: until a marker
	// in the app's admin-only folder says it was seen (the same file as on
	// Windows: paths.AppWelcomedFile).
	Welcomed: func() bool {
		_, err := os.Lstat(paths.AppWelcomedFile())
		return err == nil
	},
	MarkWelcomed: func() error {
		os.MkdirAll(paths.AppDir(), 0o700)
		return os.WriteFile(paths.AppWelcomedFile(), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
	},
}

// realWhatsNew is the card's items, with NetShield as Settings sees it.
func realWhatsNew(version string, welcome bool) []whatsnew.Item {
	var f whatsnew.Facts
	if !welcome {
		if src, err := appapi.Load(version); err == nil {
			if st := src.Settings(); st != nil {
				f.NetShield, f.Undo = st.NetShield.WhatsNewFacts(), st.UndoFacts()
			}
		}
	}
	return whatsnew.CardFor(version, welcome, f)
}

func (s *Server) whatsNewSeen(ids []string) error {
	if s.WhatsNewSeen != nil {
		return s.WhatsNewSeen(ids)
	}
	return whatsnew.MarkSeen(ids) // (only known IDs count)
}

// seenAll: the welcome tour shows the app as it is now: no "What's new"
// about any of it later.
func (s *Server) seenAll() { s.whatsNewSeen(whatsnew.IDs()) }

func (s *Server) tour() *TourFiles {
	if s.Tour != nil {
		return s.Tour
	}
	return realTour
}

// stillOwed is what of owed the app says is still left: never anything the
// install didn't leave.
func stillOwed(owed, page []string) []string {
	var out []string
	for _, it := range owed {
		if slices.Contains(page, it) {
			out = append(out, it)
		}
	}
	return out
}

// SocketPath is where the service listens for the app.
func SocketPath() string { return filepath.Join(paths.AppSocketDir(), "helper.sock") }

// GrantsPath is where the service keeps the grants (admin-only).
func GrantsPath() string { return filepath.Join(paths.AppDir(), "grants.json") }
