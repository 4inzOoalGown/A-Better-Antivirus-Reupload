package netshield

import (
	"errors"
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
	SetRouteTLDs(make([]string, MaxRouteTLDs+10))
	if len(currentRouteTLDs()) != MaxRouteTLDs {
		t.Fatal("not capped")
	}
	SetRouteTLDs(nil)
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
// its caveat (app, `aba netshield lists`), the terminal setup and
// ABA-Setup.exe (its name there).
func TestBypassWarnsAboutVPNs(t *testing.T) {
	c, ok := CategoryByID("bypass")
	if !ok || c.Default || !strings.Contains(c.Caveat, "VPN app") || !strings.Contains(c.Warn, "VPN") {
		t.Fatalf("bypass: default %v, caveat %q, warn %q", c.Default, c.Caveat, c.Warn)
	}
	b, err := os.ReadFile("../../installer/aba.iss")
	if err != nil {
		t.Skip(err)
	}
	if !strings.Contains(string(b), "ShieldNames[7] := 'DNS bypass (encrypted DNS, VPNs): "+c.Warn+"';") {
		t.Fatal("ABA-Setup.exe's DNS bypass switch doesn't warn about VPN apps")
	}
}

// A VPN's server marked slow while its tunnel was down: forgotten when the
// networks change, and never asked after another network's server about the
// VPN's own names (found in the lab: corp names failed for 10 minutes after
// a split-tunnel WireGuard reconnected).
func TestSlowMarksAfterReconnect(t *testing.T) {
	r := NewResolver(netip.MustParseAddr(Addr))
	vpn, lan := aps("10.66.0.1")[0], aps("192.168.1.1")[0]
	withVPN := Upstreams{Default: []netip.AddrPort{vpn, lan}, ByDomain: []DomainServers{{Suffix: "corp.test", Servers: []netip.AddrPort{vpn}}}}
	r.SetUpstreams(withVPN)
	r.markSlow([]netip.AddrPort{vpn})
	dom, rest := r.CurrentUpstreams().forParts("host1.corp.test")
	if got := append(r.order(dom), r.order(rest)...); got[0] != vpn {
		t.Fatalf("corp name, VPN server slow: asked %v first", got[0])
	}
	if got := r.order(r.CurrentUpstreams().Default); got[0] != lan {
		t.Fatalf("public name, VPN server slow: %v", got)
	}
	r.SetUpstreams(Upstreams{Default: []netip.AddrPort{lan}}) // tunnel down
	r.SetUpstreams(withVPN)                                  // and up again
	if got := r.order(r.CurrentUpstreams().Default); got[0] != vpn {
		t.Fatalf("after the networks changed the slow mark should be gone: %v", got)
	}
}
