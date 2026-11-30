package netshield

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func readScutil(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/scutil-dns-engaged.txt")
	if err != nil {
		t.Fatal(err)
	}
	// (Windows checks testdata out with CRLF line ends.)
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

// withoutOurs drops NetShield's resolver from a `scutil --dns` dump: what
// the Mac shows before NetShield switches in.
func withoutOurs(s string) string {
	parts := strings.Split(s, "\n\n")
	var out []string
	for _, p := range parts {
		if strings.Contains(p, "resolver #") && strings.Contains(p, "nameserver[0] : "+Addr) {
			continue
		}
		out = append(out, p)
	}
	return strings.Join(out, "\n\n")
}

// A dump from the macOS 26 VM: NetShield's resolver first, the network's
// default one, a fake VPN's split DNS for corp.test (a temporary key, like
// NetworkExtension VPNs make), an /etc/resolver file for files.test, mDNS
// domains, and the scoped part.
func TestScutilUpstreams(t *testing.T) {
	for _, dump := range []string{readScutil(t), withoutOurs(readScutil(t))} {
		rs := parseScutilDNS(dump)
		u := macUpstreams(rs)
		want := []netip.AddrPort{netip.MustParseAddrPort("[fe80::fcb2:14ff:fe7b:3865%en0]:53"), netip.MustParseAddrPort("192.168.64.1:53")}
		if !slices.Equal(u.Default, want) {
			t.Fatalf("default %v, want %v", u.Default, want)
		}
		var doms []string
		for _, d := range u.ByDomain {
			doms = append(doms, d.Suffix+"="+d.Servers[0].String())
		}
		if !slices.Equal(doms, []string{"corp.test=127.0.0.77:53", "files.test=127.0.0.77:53"}) {
			t.Fatalf("by domain %v", doms)
		}
		if c := macConflict(rs); c != "" {
			t.Fatalf("conflict %q", c)
		}
	}
	if !macHolds(parseScutilDNS(readScutil(t))) || macHolds(parseScutilDNS(withoutOurs(readScutil(t)))) {
		t.Fatal("macHolds wrong")
	}
}

// Another program with a resolver for every name (a VPN's NetworkExtension
// with match domain ""): NetShield stands back.
func TestScutilConflict(t *testing.T) {
	d := strings.Replace(readScutil(t), "nameserver[0] : "+Addr, "nameserver[0] : 100.100.100.100", 1)
	if c := macConflict(parseScutilDNS(d)); !strings.Contains(c, "100.100.100.100") {
		t.Fatalf("conflict %q", c)
	}
	if macHolds(parseScutilDNS(d)) {
		t.Fatal("holds with someone else's resolver")
	}
}

// A resolver on another port (an /etc/resolver file with "port 5353"), and
// no default resolver at all (no network).
func TestScutilPortAndNone(t *testing.T) {
	d := "DNS configuration\n\nresolver #1\n  domain   : lan\n  nameserver[0] : 10.0.0.1\n  port     : 5353\n  flags    : Request A records\n\nresolver #2\n  domain   : local\n  options  : mdns\n"
	u := macUpstreams(parseScutilDNS(d))
	if len(u.Default) != 0 || len(u.ByDomain) != 1 || u.ByDomain[0].Servers[0] != netip.MustParseAddrPort("10.0.0.1:5353") {
		t.Fatalf("%+v", u)
	}
}

func TestScutilAddScript(t *testing.T) {
	s := scutilAdd()
	if strings.Contains(s, "remove") {
		t.Fatal("remove in the session: it answers \"No such key\" when there's none")
	}
	for _, w := range []string{"d.add ServerAddresses * 127.97.98.97\n", "d.add SupplementalMatchOrders * # 1\n", "d.add SupplementalMatchDomains * \"\"\n", "add " + MacKey + " temporary\n"} {
		if !strings.Contains(s, w) {
			t.Fatalf("missing %q in %q", w, s)
		}
	}
}

// fakeScutil plays scutil's session: it remembers the key added as
// temporary and answers "show"; done closes when its input ends.
type fakeScutil struct {
	in      *io.PipeWriter // what the guard writes
	out     *io.PipeReader // what the guard reads
	held    atomic.Bool
	removed atomic.Bool // the key was taken out "by another program"
	done    chan struct{}
}

func newFakeScutil() *fakeScutil {
	f := &fakeScutil{done: make(chan struct{})}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	f.in, f.out = inW, outR
	go func() {
		defer close(f.done)
		defer outW.Close()
		sc := bufio.NewScanner(inR)
		for sc.Scan() {
			l := sc.Text()
			switch {
			case l == "remove "+MacKey && !f.held.Load():
				io.WriteString(outW, "  No such key\n")
			case l == "add "+MacKey+" temporary":
				f.held.Store(true)
			case l == "show "+MacKey:
				if f.held.Load() && !f.removed.Load() {
					io.WriteString(outW, "<dictionary> {\n  ServerAddresses : <array> {\n    0 : "+Addr+"\n  }\n}\n")
				} else {
					io.WriteString(outW, "  No such key\n")
				}
			}
		}
		f.held.Store(false) // the session ended: configd drops the key
	}()
	return f
}

type guardRun struct {
	f      *fakeScutil
	svc    *io.PipeWriter // the service's end of the guard's stdin
	beats  chan string
	result chan string
}

func startGuard(t *testing.T, probe func() error) *guardRun {
	t.Helper()
	g := &guardRun{f: newFakeScutil(), beats: make(chan string, 100), result: make(chan string, 1)}
	fromR, fromW := io.Pipe()
	g.svc = fromW
	beatR, beatW := io.Pipe()
	go func() {
		sc := bufio.NewScanner(beatR)
		for sc.Scan() {
			g.beats <- sc.Text()
		}
	}()
	go func() {
		why, err := guardLoop(g.f.in, g.f.out, fromR, beatW, probe, func() bool { return g.f.held.Load() }, 20*time.Millisecond, 3)
		if err != nil {
			why = "error: " + err.Error()
		}
		g.f.in.Close() // RunGuard ends the session
		<-g.f.done
		g.result <- why
	}()
	return g
}

func (g *guardRun) wait(t *testing.T, beat string) {
	t.Helper()
	for {
		select {
		case b := <-g.beats:
			if b == beat {
				return
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no %q from the guard", beat)
		}
	}
}

func (g *guardRun) ended(t *testing.T) string {
	t.Helper()
	select {
	case why := <-g.result:
		if g.f.held.Load() {
			t.Fatal("the key outlived the guard's session")
		}
		return why
	case <-time.After(5 * time.Second):
		t.Fatal("the guard didn't end")
	}
	return ""
}

func TestGuardFailsOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	ok := func() error { return nil }

	// The service goes away (its pipe closes: killed, crashed, updated).
	g := startGuard(t, ok)
	g.wait(t, "ready")
	if !g.f.held.Load() {
		t.Fatal("ready without the key")
	}
	g.wait(t, "ok")
	g.svc.Close()
	if why := g.ended(t); why != "the service is gone" {
		t.Fatalf("why %q", why)
	}

	// Asked to stop.
	g = startGuard(t, ok)
	g.wait(t, "ready")
	io.WriteString(g.svc, "quit\n")
	if why := g.ended(t); why != "asked to stop" {
		t.Fatalf("why %q", why)
	}

	// The resolver stops answering (a hung or SIGSTOPped service).
	var dead atomic.Bool
	g = startGuard(t, func() error {
		if dead.Load() {
			return io.ErrUnexpectedEOF
		}
		return nil
	})
	g.wait(t, "ready")
	dead.Store(true)
	if why := g.ended(t); why != "ABA's resolver stopped answering" {
		t.Fatalf("why %q", why)
	}

	// Someone takes the key out (`aba netshield off` from the CLI).
	g = startGuard(t, ok)
	g.wait(t, "ready")
	g.f.removed.Store(true)
	if why := g.ended(t); why != "taken out by another program" {
		t.Fatalf("why %q", why)
	}

	// A resolver that never answers: never switched in at all.
	g = startGuard(t, func() error { return io.ErrUnexpectedEOF })
	if why := g.ended(t); !strings.Contains(why, "doesn't answer") {
		t.Fatalf("why %q", why)
	}
}

// The loopback address the tests listen on is never added or removed.
func TestLoopbackAddrUntouched(t *testing.T) {
	a := netip.MustParseAddr("127.0.0.1")
	if err := PrepareAddr(a); err != nil {
		t.Fatal(err)
	}
	if removed, err := ReleaseAddr(a); removed || err != nil {
		t.Fatalf("ReleaseAddr(127.0.0.1) = %v, %v", removed, err)
	}
}
