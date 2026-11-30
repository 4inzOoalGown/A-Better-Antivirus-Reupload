//go:build linux || darwin

package apphelp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

const appExe = "/opt/aba/aba-app"

type rig struct {
	t        *testing.T
	s        *Server
	mu       sync.Mutex
	peer     Peer
	alive    map[int]uint64
	now      time.Time
	ran      [][]string
	stdin    []byte
	output   string
	left     []string
	welcomed bool
	news     []string // the "What's new" items not seen yet
}

func newRig(t *testing.T) *rig {
	t.Helper()
	// Short: a socket's path has to fit in ~104 bytes on macOS.
	dir, err := os.MkdirTemp("/tmp", "aph")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &rig{t: t, alive: map[int]uint64{}, now: time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC),
		output: `{"event":"step","text":"Killing it"}` + "\n" + `{"ok":true,"message":"Killed it."}` + "\n"}
	ex := appapi.Exists{Alert: func(id string) bool { return id == "20261130-100000-abcd" }}
	r.s = &Server{
		Socket: filepath.Join(dir, "s", "helper.sock"), Grants: filepath.Join(dir, "grants.json"),
		AppExe: func() string { return appExe }, CLI: "/opt/aba/aba", Version: "v1.0.0",
		PeerOf:      func(*net.UnixConn) (Peer, error) { r.mu.Lock(); defer r.mu.Unlock(); return r.peer, nil },
		Alive:       func(pid int, start uint64) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.alive[pid] == start },
		SameProgram: func(exe, want string) bool { return exe == want },
		Data: func(op string, req Request) (any, error) {
			if op == OpAlert && req.ID != "20261130-100000-abcd" {
				return nil, errors.New("no alert " + req.ID)
			}
			return map[string]string{"op": op, "id": req.ID}, nil
		},
		Exists: &ex,
		Start: func(kind string, inv appapi.Invocation, done func()) (*os.File, error) {
			r.mu.Lock()
			r.ran = append(r.ran, inv.Args)
			r.stdin = inv.Stdin
			out := r.output
			r.mu.Unlock()
			pr, pw, err := os.Pipe()
			if err != nil {
				return nil, err
			}
			go func() { pw.WriteString(out); pw.Close(); done() }()
			return pr, nil
		},
		Reveal: func() appapi.Result {
			return appapi.Result{OK: true, Message: "shown", Private: &appapi.Private{Title: "Your ntfy topic", Text: "Topic: secret"}}
		},
		Now: func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.now },
		Tour: &TourFiles{
			Left:         func() []string { r.mu.Lock(); defer r.mu.Unlock(); return r.left },
			Write:        func(l []string) error { r.mu.Lock(); defer r.mu.Unlock(); r.left = l; return nil },
			Welcomed:     func() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.welcomed },
			MarkWelcomed: func() error { r.mu.Lock(); defer r.mu.Unlock(); r.welcomed = true; return nil },
		},
		WhatsNew: func(version string, welcome bool) []whatsnew.Item {
			r.mu.Lock()
			defer r.mu.Unlock()
			out := []whatsnew.Item{}
			if welcome {
				return out
			}
			for _, id := range r.news {
				out = append(out, whatsnew.Item{ID: id, Title: id})
			}
			return out
		},
		WhatsNewSeen: func(ids []string) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.news = slices.DeleteFunc(r.news, func(id string) bool { return slices.Contains(ids, id) })
			return nil
		},
	}
	ln, err := r.s.Listen()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go r.s.Serve(ctx, ln)
	t.Cleanup(cancel)
	return r
}

func (r *rig) as(p Peer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.peer = p
	if p.PID > 0 {
		r.alive[p.PID] = p.Start
	}
}

func (r *rig) client(ticket string) *Client { return &Client{Socket: r.s.Socket, Ticket: ticket} }

var (
	root  = Peer{UID: 0, PID: 50, Start: 5, Exe: "/opt/aba/aba"}
	app   = Peer{UID: 501, PID: 100, Start: 7, Exe: appExe}
	other = Peer{UID: 501, PID: 101, Start: 8, Exe: "/home/x/evil"}
)

func (r *rig) mint(uid uint32) string {
	r.t.Helper()
	r.as(root)
	var m Minted
	if err := r.client("").Get(Request{Op: OpMint, UID: &uid}, &m); err != nil {
		r.t.Fatal(err)
	}
	if !ValidTicket(m.Ticket) {
		r.t.Fatalf("odd ticket %q", m.Ticket)
	}
	return m.Ticket
}

func TestSocketMode(t *testing.T) {
	r := newRig(t)
	fi, err := os.Stat(r.s.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 || fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("socket mode %v", fi.Mode())
	}
	di, _ := os.Stat(filepath.Dir(r.s.Socket))
	if di.Mode().Perm() != 0o755 {
		t.Errorf("folder mode %v", di.Mode())
	}
}

func TestNoTicketOnlyLocked(t *testing.T) {
	r := newRig(t)
	r.as(app)
	c := r.client("")
	in, err := c.Info()
	if err != nil || in.Full || len(in.WhatsNew) != 0 {
		t.Fatalf("info without a ticket: %+v %v", in, err)
	}
	if _, err := c.Raw(Request{Op: OpLocked}); err != nil {
		t.Errorf("locked: %v", err)
	}
	for _, op := range []string{OpSnapshot, OpAlert, OpHistory, OpBaits, OpSettings, OpCatalog, OpTrusted, OpPending, OpWelcomeDone, OpSetupLeft, OpWhatsNewSeen} {
		if _, err := c.Raw(Request{Op: op}); err == nil || !strings.Contains(err.Error(), "administrator") {
			t.Errorf("%s without a ticket: %v", op, err)
		}
	}
	if err := c.Act(context.Background(), "kill", "20261130-100000-abcd", "", func(string) {}); err == nil {
		t.Error("act without a ticket ran")
	}
	if len(r.ran) != 0 {
		t.Errorf("ran %v", r.ran)
	}
	// A made-up ticket is no ticket.
	if in, _ := r.client(strings.Repeat("a", 64)).Info(); in.Full {
		t.Error("made-up ticket worked")
	}
}

func TestOnlyRootMints(t *testing.T) {
	r := newRig(t)
	r.as(app)
	uid := uint32(501)
	if err := r.client("").Get(Request{Op: OpMint, UID: &uid}, nil); err == nil {
		t.Fatal("uid 501 minted a ticket")
	}
	tk := r.mint(501)
	r.as(app)
	if in, err := r.client(tk).Info(); err != nil || !in.Full {
		t.Fatalf("minted ticket: %+v %v", in, err)
	}
}

func TestTicketBindsToFirstApp(t *testing.T) {
	r := newRig(t)
	tk := r.mint(501)
	// Another person's program, and a program of the same person that isn't
	// the app: refused, and the ticket stays for the app.
	r.as(Peer{UID: 502, PID: 200, Start: 1, Exe: appExe})
	if in, _ := r.client(tk).Info(); in.Full {
		t.Error("another uid used the ticket")
	}
	r.as(other)
	if in, _ := r.client(tk).Info(); in.Full {
		t.Error("a program that isn't the app used the ticket")
	}
	r.as(app)
	if in, _ := r.client(tk).Info(); !in.Full {
		t.Fatal("the app couldn't use its ticket")
	}
	// Bound now: a second copy of the app (another pid, or the same pid
	// reused by a later process) can't.
	r.as(Peer{UID: 501, PID: 102, Start: 9, Exe: appExe})
	if in, _ := r.client(tk).Info(); in.Full {
		t.Error("a second app process used a bound ticket")
	}
	r.as(Peer{UID: 501, PID: 100, Start: 70, Exe: appExe})
	if in, _ := r.client(tk).Info(); in.Full {
		t.Error("a reused pid used a bound ticket")
	}
	r.as(app)
	if v, err := r.client(tk).Raw(Request{Op: OpSnapshot}); err != nil || !strings.Contains(string(v), "snapshot") {
		t.Errorf("snapshot: %s %v", v, err)
	}
	if !r.s.HasApp(501) || r.s.HasApp(502) {
		t.Error("HasApp")
	}
}

func TestTicketExpires(t *testing.T) {
	r := newRig(t)
	tk := r.mint(501)
	r.mu.Lock()
	r.now = r.now.Add(ticketLife + time.Second)
	r.mu.Unlock()
	r.as(app)
	if in, _ := r.client(tk).Info(); in.Full {
		t.Error("an expired ticket worked")
	}
}

func TestGrantOutlivesTheService(t *testing.T) {
	r := newRig(t)
	tk := r.mint(501)
	r.as(app)
	if in, _ := r.client(tk).Info(); !in.Full {
		t.Fatal("no grant")
	}
	// The service restarts (an update): the grant is still the app's.
	s2 := &Server{Grants: r.s.Grants, Alive: r.s.Alive, Now: r.s.Now}
	if !s2.HasApp(501) {
		t.Fatal("grant lost over a restart")
	}
	b, _ := os.ReadFile(r.s.Grants)
	if strings.Contains(string(b), tk) {
		t.Error("the grants file holds the ticket itself")
	}
	fi, _ := os.Stat(r.s.Grants)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("grants file mode %v", fi.Mode())
	}
	// The app ends: its grant goes.
	r.mu.Lock()
	delete(r.alive, app.PID)
	r.mu.Unlock()
	s3 := &Server{Grants: r.s.Grants, Alive: r.s.Alive, Now: r.s.Now}
	if s3.HasApp(501) {
		t.Error("a dead app's grant stayed")
	}
}

func TestAct(t *testing.T) {
	r := newRig(t)
	tk := r.mint(501)
	r.as(app)
	c := r.client(tk)
	var lines []string
	if err := c.Act(context.Background(), "kill", "20261130-100000-abcd", "", func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || !strings.Contains(lines[1], "Killed it") {
		t.Errorf("lines %q", lines)
	}
	if got := strings.Join(r.ran[0], " "); got != "kill --json --yes -- 20261130-100000-abcd" {
		t.Errorf("ran %q", got)
	}
	// What appapi refuses, the service refuses.
	for _, a := range [][3]string{{"kill", "20261130-100000-ffff", ""}, {"kill", "--help", ""}, {"rm", "", ""}, {"preset", "", "everything"},
		{"bait-add-file", "", "relative/path"}, {"ignore-add", "", `{"path":"*"}`}} {
		err := c.Act(context.Background(), a[0], a[1], a[2], func(string) {})
		var ref *appapi.RefusedError
		if !errors.As(err, &ref) {
			t.Errorf("%v: %v, want refused", a, err)
		}
	}
	if len(r.ran) != 1 {
		t.Errorf("ran %d actions", len(r.ran))
	}
	// Secrets go to the CLI on stdin.
	if err := c.Act(context.Background(), "canary-on", "", `{"email":"a@example.com"}`, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r.stdin), "a@example.com") || strings.Contains(strings.Join(r.ran[1], " "), "example.com") {
		t.Errorf("canary-on: args %q stdin %q", r.ran[1], r.stdin)
	}
	// The Actor on the app's side, through the socket.
	actor := &appapi.Actor{Remote: c.Act}
	if res := actor.Act("kill", "20261130-100000-abcd", ""); !res.OK || res.Message != "Killed it." {
		t.Errorf("actor: %+v", res)
	}
	if res := actor.Act("kill", "nope", ""); res.OK || !strings.Contains(res.Message, "not an alert") {
		t.Errorf("actor refused: %+v", res)
	}
	rv, err := c.Reveal()
	if err != nil || !rv.OK || rv.Text != "Topic: secret" {
		t.Errorf("reveal: %+v %v", rv, err)
	}
}

func TestBusy(t *testing.T) {
	r := newRig(t)
	tk := r.mint(501)
	r.as(app)
	release := make(chan struct{})
	r.s.Start = func(kind string, inv appapi.Invocation, done func()) (*os.File, error) {
		pr, pw, _ := os.Pipe()
		go func() { <-release; pw.WriteString(`{"ok":true,"message":"done"}` + "\n"); pw.Close(); done() }()
		return pr, nil
	}
	c := r.client(tk)
	errc := make(chan error)
	go func() { errc <- c.Act(context.Background(), "test", "", "", func(string) {}) }()
	time.Sleep(200 * time.Millisecond)
	err := c.Act(context.Background(), "test", "", "", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "busy") {
		t.Errorf("second action: %v", err)
	}
	close(release)
	if err := <-errc; err != nil {
		t.Error(err)
	}
	// Straight after, with no pause: the slot comes free within the grace.
	if err := c.Act(context.Background(), "test", "", "", func(string) {}); err != nil {
		t.Errorf("after: %v", err)
	}
}

func TestBackToBackActions(t *testing.T) {
	// The app asks for the next action the moment the last one's output
	// ends, before the service has seen the CLI exit.
	r := newRig(t)
	tk := r.mint(501)
	r.as(app)
	r.s.Start = func(kind string, inv appapi.Invocation, done func()) (*os.File, error) {
		pr, pw, _ := os.Pipe()
		go func() {
			pw.WriteString(`{"ok":true,"message":"done"}` + "\n")
			pw.Close()
			time.Sleep(100 * time.Millisecond) // the CLI's exit, seen late
			done()
		}()
		return pr, nil
	}
	c := r.client(tk)
	for i := 0; i < 5; i++ {
		if err := c.Act(context.Background(), "test", "", "", func(string) {}); err != nil {
			t.Fatalf("action %d: %v", i, err)
		}
	}
}

func TestActOutputOutlivesTheConnection(t *testing.T) {
	// The CLI's output reaches the app even with the service gone (an
	// uninstall): the app holds the pipe itself.
	r := newRig(t)
	tk := r.mint(501)
	r.as(app)
	gate := make(chan struct{})
	r.s.Start = func(kind string, inv appapi.Invocation, done func()) (*os.File, error) {
		pr, pw, _ := os.Pipe()
		go func() {
			<-gate
			pw.WriteString(`{"ok":true,"message":"ABA is uninstalled.","details":{"canaryLinks":["https://canarytokens.org/manage?x"]}}` + "\n")
			pw.Close()
			done()
		}()
		return pr, nil
	}
	got := make(chan appapi.Result)
	go func() { got <- (&appapi.Actor{Remote: r.client(tk).Act}).Act("uninstall", "", "") }()
	time.Sleep(200 * time.Millisecond)
	os.Remove(r.s.Socket) // nobody to ask any more
	close(gate)
	res := <-got
	if !res.OK || res.Private == nil || !strings.Contains(res.Private.Text, "canarytokens.org/manage") || strings.Contains(res.Message, "://") {
		t.Errorf("uninstall result: %+v", res)
	}
}

func TestPendingAndShown(t *testing.T) {
	r := newRig(t)
	if r.s.Open(501, "20261130-100000-abcd") {
		t.Error("Open without an app")
	}
	tk := r.mint(501)
	r.as(app)
	c := r.client(tk)
	c.Info()
	if !r.s.Open(501, "20261130-100000-abcd") || !r.s.Open(501, "20261130-100000-abcd") {
		t.Fatal("Open with the app")
	}
	var id string
	if err := c.Get(Request{Op: OpPending}, &id); err != nil || id != "20261130-100000-abcd" {
		t.Errorf("pending %q %v", id, err)
	}
	if err := c.Get(Request{Op: OpPending}, &id); err != nil || id != "" {
		t.Errorf("pending twice %q %v", id, err)
	}
	if r.s.Shown(501, "20261130-100000-abcd") {
		t.Error("shown before")
	}
	c.Get(Request{Op: OpShown, ID: "20261130-100000-abcd"}, nil)
	if !r.s.Shown(501, "20261130-100000-abcd") || r.s.Shown(501, "20261130-100000-abcd") {
		t.Error("shown once")
	}
	if r.s.Shown(502, "20261130-100000-abcd") {
		t.Error("shown for another uid")
	}
}

func TestOddRequests(t *testing.T) {
	r := newRig(t)
	r.as(app)
	for _, raw := range []string{"", "x", `{"op":"info","extra":1}`, strings.Repeat("a", maxRequest+10)} {
		nc, err := net.Dial("unix", r.s.Socket)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(nc, raw)
		nc.(*net.UnixConn).CloseWrite()
		var resp Response
		json.NewDecoder(nc).Decode(&resp)
		nc.Close()
		if resp.OK {
			t.Errorf("%.20q: ok", raw)
		}
	}
}

func TestTour(t *testing.T) {
	r := newRig(t)
	r.mu.Lock()
	r.left = []string{"phone", "netshield"}
	r.mu.Unlock()
	tk := r.mint(501)
	r.as(app)
	c := r.client(tk)
	in, _ := c.Info()
	if !in.Welcome || len(in.Tour) != 2 {
		t.Fatalf("info %+v", in)
	}
	// The page can't add what the install didn't leave.
	if err := c.Get(Request{Op: OpSetupLeft, Left: []string{"netshield", "miners"}}, nil); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	left, welcomed := r.left, r.welcomed
	r.mu.Unlock()
	if len(left) != 1 || left[0] != "netshield" || !welcomed {
		t.Errorf("left %v welcomed %v", left, welcomed)
	}
	in, _ = c.Info()
	if in.Welcome {
		t.Error("welcome again")
	}
}

func TestSlots(t *testing.T) {
	r := newRig(t)
	// One account can't hold more than its share, nor take root's or the
	// app's.
	var rel []func()
	for i := 0; i < perUIDSlots; i++ {
		f, ok := r.s.admit(Peer{UID: 700, PID: 1000 + i, Start: 1})
		if !ok {
			t.Fatalf("slot %d refused", i)
		}
		rel = append(rel, f)
	}
	if _, ok := r.s.admit(Peer{UID: 700, PID: 2000, Start: 1}); ok {
		t.Error("one account got more than its share")
	}
	for u := uint32(701); u < 701+otherSlots; u++ {
		if f, ok := r.s.admit(Peer{UID: u, PID: int(u), Start: 1}); ok {
			rel = append(rel, f)
		}
	}
	if _, ok := r.s.admit(Peer{UID: 999, PID: 3000, Start: 1}); ok {
		t.Error("past the shared slots")
	}
	if f, ok := r.s.admit(root); !ok {
		t.Error("root refused while others are full")
	} else {
		f()
	}
	tk := r.mint(501)
	r.as(app)
	if in, _ := r.client(tk).Info(); !in.Full {
		t.Fatal("no grant")
	}
	if f, ok := r.s.admit(app); !ok {
		t.Error("the granted app refused while others are full")
	} else {
		f()
	}
	for _, f := range rel {
		f()
	}
	if _, ok := r.s.admit(Peer{UID: 700, PID: 2000, Start: 1}); !ok {
		t.Error("slots not given back")
	}
}

func TestSlowRequestDropped(t *testing.T) {
	r := newRig(t)
	r.as(other)
	nc, err := net.Dial("unix", r.s.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	buf := make([]byte, 512)
	nc.Read(buf) // nothing sent: the service gives up on it
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("a silent connection was held %v", d)
	}
}

// "What's new" on macOS and Linux: with a grant only, never with the tour;
// seen is remembered by the service.
func TestWhatsNew(t *testing.T) {
	r := newRig(t)
	r.mu.Lock()
	r.news = []string{"app", "netshield"}
	r.left = []string{"phone"}
	r.mu.Unlock()
	tk := r.mint(501)
	r.as(app)
	c := r.client(tk)
	if in, _ := c.Info(); !in.Welcome || len(in.WhatsNew) != 0 {
		t.Fatalf("with the tour: %+v", in)
	}
	// The tour seen: everything up to now counts as seen as well.
	if err := c.Get(Request{Op: OpWelcomeDone}, nil); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	news := slices.Clone(r.news)
	r.mu.Unlock()
	if len(news) != 0 {
		t.Fatalf("after the tour: %v", news)
	}
	r.mu.Lock()
	r.news, r.left = []string{"app", "netshield"}, nil
	r.mu.Unlock()
	in, _ := c.Info()
	if len(in.WhatsNew) != 2 || in.WhatsNew[0].ID != "app" {
		t.Fatalf("updated: %+v", in.WhatsNew)
	}
	var ok bool
	if err := c.Get(Request{Op: OpWhatsNewSeen, IDs: []string{"app"}}, &ok); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if in, _ := c.Info(); len(in.WhatsNew) != 1 || in.WhatsNew[0].ID != "netshield" {
		t.Fatalf("after seen: %+v", in.WhatsNew)
	}
	if _, err := c.Raw(Request{Op: OpWhatsNewSeen, IDs: make([]string, 65)}); err == nil {
		t.Error("a huge list was taken")
	}
}
