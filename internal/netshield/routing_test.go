package netshield

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func aps(s ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, x := range s {
		out = append(out, netip.AddrPortFrom(netip.MustParseAddr(x), 53))
	}
	return out
}

// A full-tunnel VPN on Linux (wg-quick sets "~." on its tunnel, as
// NetworkManager does on a full-tunnel VPN): resolved asks only the tunnel's
// server, so NetShield must too. Found in the lab: NetShield also asked the
// LAN's server whenever the VPN's took 400 ms, a leak past the tunnel.
func TestResolvedUpstreamsFullTunnel(t *testing.T) {
	lan := &resolvedLink{name: "enp0s1", defaultRoute: true, servers: aps("10.0.2.3")}
	wg := &resolvedLink{name: "wg0", defaultRoute: true, servers: aps("10.66.0.1"), domains: []string{"corp.test", "."}, routeAll: true}
	u := resolvedUpstreams(aps("9.9.9.9"), nil, []*resolvedLink{lan, wg}, 0)
	if !slices.Equal(u.Default, aps("10.66.0.1")) {
		t.Fatalf("default = %v, want only the tunnel's server", u.Default)
	}
	if got := u.For("host1.corp.test"); !slices.Equal(got, aps("10.66.0.1", "10.66.0.1")) && !slices.Equal(got, aps("10.66.0.1")) {
		t.Fatalf("corp.test -> %v", got)
	}
	// Two networks claiming every name: resolved asks both, so may NetShield.
	lan.routeAll, lan.domains = true, []string{"."}
	u = resolvedUpstreams(nil, nil, []*resolvedLink{lan, wg}, 0)
	if len(u.Default) != 2 {
		t.Fatalf("default = %v", u.Default)
	}
	// "~." on a network without servers claims nothing.
	u = resolvedUpstreams(nil, nil, []*resolvedLink{{name: "x", routeAll: true, domains: []string{"."}}, {name: "eth", defaultRoute: true, servers: aps("192.168.1.1")}}, 0)
	if !slices.Equal(u.Default, aps("192.168.1.1")) {
		t.Fatalf("default = %v", u.Default)
	}
}

// Without a network that claims every name: the whole system's servers,
// then every default-route network's; a split VPN (no default route, its own
// domain only) is asked only about its domain.
func TestResolvedUpstreamsSplit(t *testing.T) {
	lan := &resolvedLink{name: "eth0", defaultRoute: true, servers: aps("192.168.1.1"), domains: []string{"lan"}}
	vpn := &resolvedLink{name: "tun0", defaultRoute: false, servers: aps("10.68.0.1"), domains: []string{"corp.test"}}
	u := resolvedUpstreams(aps("9.9.9.9"), aps("1.1.1.1", Addr), []*resolvedLink{lan, vpn}, 0)
	if !slices.Equal(u.Default, aps("9.9.9.9", "1.1.1.1", "192.168.1.1")) {
		t.Fatalf("default = %v", u.Default)
	}
	if got := u.For("wiki.corp.test"); got[0] != aps("10.68.0.1")[0] {
		t.Fatalf("corp.test -> %v", got)
	}
	if got := u.For("router.lan"); got[0] != aps("192.168.1.1")[0] {
		t.Fatalf("lan -> %v", got)
	}
}

// Windows: a full-tunnel VPN asked first (lowest metric) and carrying the
// internet: only its servers. A split one (asked first, the internet through
// the Wi-Fi): Windows' order, both. Unknown route: as before.
func TestWindowsUpstreams(t *testing.T) {
	wifi := winAdapter{index: 7, metric: 35, gateway: true, servers: aps("192.168.1.1", "fe80::1"), suffixes: []string{"lan"}}
	wg := winAdapter{index: 12, metric: 5, servers: aps("10.66.0.1"), suffixes: []string{"corp.test"}}
	u := windowsUpstreams([]winAdapter{wifi, wg}, 12)
	if !slices.Equal(u.Default, aps("10.66.0.1")) {
		t.Fatalf("full tunnel: default = %v", u.Default)
	}
	if got := u.For("router.lan"); got[0] != aps("192.168.1.1")[0] {
		t.Fatalf("the Wi-Fi's own suffix still goes to its server: %v", got)
	}
	u = windowsUpstreams([]winAdapter{wifi, wg}, 7)
	if !slices.Equal(u.Default, aps("10.66.0.1", "192.168.1.1", "fe80::1")) {
		t.Fatalf("split tunnel: default = %v", u.Default)
	}
	u = windowsUpstreams([]winAdapter{wifi, wg}, 0)
	if len(u.Default) != 3 {
		t.Fatalf("unknown route: default = %v", u.Default)
	}
	// One network: its servers, link-local IPv6 last.
	w := wifi
	w.servers = aps("fe80::1", "192.168.1.1")
	u = windowsUpstreams([]winAdapter{w}, 7)
	if !slices.Equal(u.Default, aps("192.168.1.1", "fe80::1")) {
		t.Fatalf("one network: default = %v", u.Default)
	}
}

// A full-tunnel VPN that's a default route without claiming every name
// (OpenVPN's update-systemd-resolved): resolved asks it and the LAN at once;
// NetShield asks it first, the network the internet goes through. Found in
// the lab: NetShield asked the LAN first, so every name left past the tunnel.
func TestResolvedUpstreamsInternetFirst(t *testing.T) {
	lan := &resolvedLink{index: 2, name: "enp0s1", defaultRoute: true, servers: aps("10.0.2.3")}
	tun := &resolvedLink{index: 9, name: "tun0", defaultRoute: true, servers: aps("10.67.0.1"), domains: []string{"corp.test"}}
	u := resolvedUpstreams(nil, nil, []*resolvedLink{lan, tun}, 9)
	if !slices.Equal(u.Default, aps("10.67.0.1", "10.0.2.3")) {
		t.Fatalf("default = %v, want the tunnel's first", u.Default)
	}
	u = resolvedUpstreams(nil, nil, []*resolvedLink{lan, tun}, 2)
	if !slices.Equal(u.Default, aps("10.0.2.3", "10.67.0.1")) {
		t.Fatalf("default = %v", u.Default)
	}
	if internetInterface() < 0 {
		t.Fatal("negative index")
	}
}

// The drop-in names the lists' top-level domains only while a network
// claims every name, and is exactly the old one otherwise.
func TestResolvedDropIn(t *testing.T) {
	plain := resolvedDropIn(false, []string{"com", "net"})
	if !strings.HasSuffix(plain, "[Resolve]\nDNS=\nDNS="+Addr+"\nDomains=~.\n") || strings.Contains(plain, "~com") {
		t.Fatalf("plain drop-in:\n%s", plain)
	}
	if resolvedDropIn(true, nil) != plain {
		t.Fatal("no TLDs known: the plain drop-in")
	}
	c := resolvedDropIn(true, []string{"com", "net", "xn--p1ai"})
	if !strings.Contains(c, "Domains=~.\nDomains=~com ~net ~xn--p1ai\n") {
		t.Fatalf("claimed drop-in:\n%s", c)
	}
}

// The lists' top-level domains: counted while parsing, the most common kept,
// local-only names never.
func TestRouteTLDsCounted(t *testing.T) {
	l, err := ParseList(strings.NewReader("a.com\nb.com\nc.net\nx.local\nads.ru\nm.ru\nn.ru\n"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if l.TLDs["com"] != 2 || l.TLDs["ru"] != 3 || l.TLDs["net"] != 1 {
		t.Fatalf("tlds = %v", l.TLDs)
	}
	top := topTLDs(l.TLDs, 2)
	if len(top) != 2 || top["ru"] != 3 || top["com"] != 2 {
		t.Fatalf("top = %v", top)
	}
	// Capped by frequency, not by name: the list comes most names first.
	many := []string{"zz"}
	for i := 0; i < MaxRouteTLDs+10; i++ {
		many = append(many, fmt.Sprintf("a%03d", i))
	}
	SetRouteTLDs(many)
	got := currentRouteTLDs()
	if len(got) != MaxRouteTLDs || !slices.Contains(got, "zz") || !slices.IsSorted(got) {
		t.Fatalf("capped wrong: %d, zz kept %v, sorted %v", len(got), slices.Contains(got, "zz"), slices.IsSorted(got))
	}
	SetRouteTLDs(nil)
}

// RouteTLDs: from lists.json, most names first, local-only names never, and
// how many listed names they cover.
func TestRouteTLDsFromIndex(t *testing.T) {
	dir := t.TempDir()
	old := Dir
	Dir = func() string { return dir }
	defer func() { Dir = old }()
	ix := Index{Sources: map[string]SourceState{
		"hagezi-tif":   {Count: 100, TLDs: map[string]int{"com": 50, "ru": 30, "local": 5}, TLDOthers: 15},
		"hagezi-multi": {Count: 20, TLDs: map[string]int{"xyz": 20}},
	}}
	if err := SaveIndex(ix); err != nil {
		t.Fatal(err)
	}
	tlds, routed, total := RouteTLDs([]string{"malware", "ads"}, 2)
	if !slices.Equal(tlds, []string{"com", "ru"}) || routed != 80 || total != 120 {
		t.Fatalf("tlds %v routed %d total %d", tlds, routed, total)
	}
}

// A copy kept from before ABA counted top-level domains is fetched again once.
func TestDueWithoutTLDs(t *testing.T) {
	now := time.Now()
	st := SourceState{Count: 10, Fetched: now.Add(-time.Hour), LastTry: now.Add(-time.Hour)}
	if !Due(st, now.Add(time.Second)) {
		t.Fatal("an old copy without TLDs should be fetched again")
	}
	st.TLDs = map[string]int{"com": 1}
	if Due(st, now) {
		t.Fatal("a fresh copy with TLDs isn't due")
	}
}

// Windows: a VPN's kill switch blocks questions to NetShield's own address;
// it stands back then (and says why), but not for one missed question.
func TestSelfBlocked(t *testing.T) {
	calls := 0
	ok := func(string, time.Duration) error { calls++; return nil }
	if selfBlocked(ok) != "" || calls != 1 {
		t.Fatal("answered: not blocked")
	}
	n := 0
	once := func(string, time.Duration) error {
		n++
		if n == 1 {
			return errors.New("i/o timeout")
		}
		return nil
	}
	if selfBlocked(once) != "" {
		t.Fatal("one miss isn't a block")
	}
	denied := func(string, time.Duration) error {
		return &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("wsasend", syscall.Errno(10013))}
	}
	if selfBlocked(denied) != KillSwitch {
		t.Fatalf("WSAEACCES: %q", selfBlocked(denied))
	}
	if w := selfBlocked(func(string, time.Duration) error { return errors.New("i/o timeout") }); w == "" || w == KillSwitch {
		t.Fatalf("silent: %q", w)
	}
}

// The DNS bypass list warns about VPN apps wherever it can be switched on:
// its caveat (the app's NetShield tab, `aba netshield lists`) and a few words
// next to its switch (the terminal setup, the app's welcome tour).
func TestBypassWarnsAboutVPNs(t *testing.T) {
	c, ok := CategoryByID("bypass")
	if !ok || c.Default || !strings.Contains(c.Caveat, "VPN app") || !strings.Contains(c.Warn, "VPN") {
		t.Fatalf("bypass: default %v, caveat %q, warn %q", c.Default, c.Caveat, c.Warn)
	}
	b, err := os.ReadFile("../../cmd/aba-app/frontend/js/screens/welcome.js")
	if err != nil {
		t.Skip(err)
	}
	if !strings.Contains(string(b), "l.warn") {
		t.Fatal("the welcome tour doesn't show a list's warning next to its switch")
	}
}

// The kill-switch check counts any answer as "not blocked": a SERVFAIL (every
// slot busy while the network's servers are slow) isn't a kill switch.
// Found in review: Probe (NetShield's own answer only) made a slow network
// look like a kill switch, and NetShield flapped in and out.
func TestReachCountsServfail(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if q, ok := ParseQuestion(buf[:n]); ok {
				pc.WriteTo(reply(buf[:n], q, rcodeServFail, nil, 0), a)
			}
		}
	}()
	at := pc.LocalAddr().String()
	if err := Reach(at, time.Second); err != nil {
		t.Fatalf("a SERVFAIL is an answer: %v", err)
	}
	if err := Probe(at, time.Second); err == nil {
		t.Fatal("Probe (the watchdog's) still wants NetShield's own answer")
	}
	if selfBlocked(func(string, time.Duration) error { return Reach(at, time.Second) }) != "" {
		t.Fatal("selfBlocked with a SERVFAIL")
	}
	pc.Close()
	if Reach(at, 300*time.Millisecond) == nil {
		t.Fatal("nothing listening: not reached")
	}
}
