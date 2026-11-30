package netshield

// Which of the computer's own DNS servers NetShield passes questions to, as
// plain logic (so it's tested on every system). The rule everywhere: ask the
// servers the system itself would have asked, and no others. A VPN that
// takes every name for its own DNS server (a full tunnel) must not see
// NetShield ask the home network's server as well: that's a DNS leak, past
// the tunnel, that the VPN alone wouldn't have.

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// resolvedLink is one network as systemd-resolved sees it (Linux).
type resolvedLink struct {
	index        int32
	name         string
	defaultRoute bool
	dot          string
	servers      []netip.AddrPort
	domains      []string // routing and search domains ("." for ~.)
	routeAll     bool     // it has the routing-only domain "~.": every name is its
}

// resolvedUpstreams is where systemd-resolved sends a name that's under no
// network's own domain, and so where NetShield passes it on. conf: the
// servers set for the whole system in resolved.conf (which NetShield's
// drop-in sets aside); global: resolved's own global servers.
//
// resolved asks only the networks with the longest matching domain. "~."
// matches every name, so a network that has it (wg-quick sets it on its
// tunnel; NetworkManager on a full-tunnel VPN) takes every name, and the
// networks that are merely a default route (the Wi-Fi's or the LAN's DHCP
// servers) aren't asked at all. Without one, resolved asks every network
// that's a default route, and the global servers, all at once (the first
// answer wins). NetShield asks one after the other, so it asks first the
// network the internet goes through (inet, its interface index; 0: unknown):
// a full-tunnel VPN that didn't claim every name (OpenVPN with
// update-systemd-resolved) is asked before the LAN.
//
// A network's own domains go to its servers first, whatever happens to the
// rest (a VPN's company names, a router's ".lan").
func resolvedUpstreams(conf, global []netip.AddrPort, links []*resolvedLink, inet int32) Upstreams {
	var u Upstreams
	add := func(a netip.AddrPort) {
		if a.Addr().String() != Addr && !slices.Contains(u.Default, a) {
			u.Default = append(u.Default, a)
		}
	}
	claimed := false
	for _, l := range links {
		if l.routeAll && len(l.servers) > 0 {
			claimed = true
			for _, a := range l.servers {
				add(a)
			}
		}
	}
	if !claimed {
		for _, l := range links {
			if l.defaultRoute && inet != 0 && l.index == inet {
				for _, a := range l.servers {
					add(a)
				}
			}
		}
		for _, a := range conf {
			add(a)
		}
		for _, a := range global {
			add(a)
		}
		for _, l := range links {
			if l.defaultRoute {
				for _, a := range l.servers {
					add(a)
				}
			}
		}
	}
	for _, l := range links {
		if len(l.servers) == 0 {
			continue
		}
		for _, d := range l.domains {
			if d != "." {
				u.ByDomain = append(u.ByDomain, DomainServers{Suffix: d, Servers: l.servers})
			}
		}
	}
	return u
}

// winAdapter is one network adapter that's up and has DNS servers (Windows).
type winAdapter struct {
	index    uint32
	metric   uint32
	gateway  bool
	servers  []netip.AddrPort
	suffixes []string
}

// windowsUpstreams is where Windows' DNS Client sends a name, and so where
// NetShield passes it on: the adapters' servers, lowest interface metric
// first, as Windows asks them (a VPN's tunnel, metric 5 as a rule and often
// without a gateway address, WireGuard's routes have no next hop, before
// Wi-Fi or Ethernet; same metric: the one with a gateway first). best is the
// adapter Windows sends internet traffic through (0: unknown).
//
// When the adapter Windows asks first is also the one the internet goes
// through (a full-tunnel VPN while it's connected, or a PC on one network),
// only its servers are asked: the others are another network's, past the
// tunnel (a DNS leak the VPN alone wouldn't have; its kill switch, where it
// has one, blocks them anyway). They still answer for their own DNS
// suffixes. A split-tunnel VPN (asked first, the internet through the
// Wi-Fi) keeps Windows' order: the VPN's servers, then the Wi-Fi's.
func windowsUpstreams(ads []winAdapter, best uint32) Upstreams {
	ads = slices.Clone(ads)
	sort.SliceStable(ads, func(i, j int) bool {
		if ads[i].metric != ads[j].metric {
			return ads[i].metric < ads[j].metric
		}
		return ads[i].gateway && !ads[j].gateway
	})
	var u Upstreams
	for n, ad := range ads {
		if n > 0 && best != 0 && ads[0].index == best {
			break
		}
		// An adapter's link-local IPv6 servers last (a router's or a VM
		// host's that often never answers): Windows asks IPv4 ones first too.
		sv := slices.Clone(ad.servers)
		sort.SliceStable(sv, func(i, j int) bool {
			return !sv[i].Addr().IsLinkLocalUnicast() && sv[j].Addr().IsLinkLocalUnicast()
		})
		for _, s := range sv {
			if !slices.Contains(u.Default, s) {
				u.Default = append(u.Default, s)
			}
		}
	}
	for _, ad := range ads {
		for _, s := range ad.suffixes {
			u.ByDomain = append(u.ByDomain, DomainServers{Suffix: s, Servers: ad.servers})
		}
	}
	return u
}

// internetInterface is the index of the interface the system sends
// internet traffic through now (0: unknown). Only a route lookup: a UDP
// "connection" sends nothing.
func internetInterface() int32 {
	c, err := net.Dial("udp4", "8.8.8.8:53")
	if err != nil {
		return 0
	}
	defer c.Close()
	la, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok {
		return 0
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return 0
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(la.IP) {
				return int32(ifc.Index)
			}
		}
	}
	return 0
}

// MaxRouteTLDs is how many top-level domains NetShield's Linux setting may
// name (RouteTLDs): systemd-resolved takes at most 256 domains for the
// whole system (1024 from systemd 258), "~." and any of the system's own
// included.
const MaxRouteTLDs = 240

var routeTLDs atomic.Pointer[[]string]

// SetRouteTLDs sets the top-level domains NetShield names as its own while a
// network claims every name (Linux; RouteTLDs): t is most names first, the
// first MaxRouteTLDs of it are kept, sorted.
func SetRouteTLDs(t []string) {
	t = slices.Clone(t)
	if len(t) > MaxRouteTLDs {
		t = t[:MaxRouteTLDs]
	}
	slices.Sort(t)
	routeTLDs.Store(&t)
}

func currentRouteTLDs() []string {
	if p := routeTLDs.Load(); p != nil {
		return *p
	}
	return nil
}

// resolvedDropIn is NetShield's resolved.conf drop-in. claimed: a network
// claims every name ("~."): then NetShield's setting also names the
// top-level domains of its lists, each a longer match than the network's
// "~.", so resolved asks only NetShield about names under them (and
// NetShield asks that network's servers). Without them resolved asks both
// at once and takes the first answer: the VPN's, from its cache, after the
// first lookup (systemd 262, Fedora 45, NetworkManager's WireGuard), which
// undid every block. A network's own domains ("corp.example.com") are
// longer still, and keep going straight to its servers.
func resolvedDropIn(claimed bool, tlds []string) string {
	s := "# A Better Antivirus: NetShield. Sends DNS lookups to ABA's filter on this\n" +
		"# computer, which asks this computer's own DNS servers. Removed whenever ABA's\n" +
		"# service stops, by `aba netshield off`, `aba uninstall`, and every restart.\n" +
		"# The empty DNS= first: a DNS server set for the whole system (resolved.conf)\n" +
		"# would otherwise come before ABA's. NetShield asks it instead.\n"
	if claimed && len(tlds) > 0 {
		s += "# A network (a VPN) claims every name now: the top-level domains of NetShield's\n" +
			"# lists are named too, so lookups under them come here only (and go on to it).\n"
	}
	s += "[Resolve]\nDNS=\nDNS=" + Addr + "\nDomains=~.\n"
	if claimed && len(tlds) > 0 {
		s += "Domains=~" + strings.Join(tlds, " ~") + "\n"
	}
	return s
}

// KillSwitch is why NetShield stands back while DNS can't reach its own
// address on this PC.
const KillSwitch = "a VPN's kill switch lets DNS reach only the VPN's own server (WireGuard's \"Block untunneled traffic\", OpenVPN's block-outside-dns), so NetShield stands back while the VPN is connected"

// wsaeAccess is Windows' WSAEACCES: what a send gets when a Windows Filtering
// Platform rule blocks it.
const wsaeAccess = syscall.Errno(10013)

// selfBlocked says why NetShield must stand back when a question to its
// own address doesn't get through ("" when it does). A VPN's kill switch
// (WireGuard's, OpenVPN's block-outside-dns) is a Windows Filtering
// Platform rule that blocks DNS to every server but the VPN's, loopback
// addresses included, for every program but the VPN's own. Found in the
// lab: with the rule in place, every lookup waited about a second on ABA's
// blocked address, then went to the VPN's server unfiltered, and nothing
// said so. reach is Reach: any answer counts, a SERVFAIL included (the
// resolver busy while the network's servers are slow isn't blocked). Asked
// twice (a missed question isn't a block); a resolver that never answers
// mustn't be in the way either.
func selfBlocked(reach func(string, time.Duration) error) string {
	var err error
	for i := 0; i < 2; i++ {
		if err = reach(Addr+":53", 400*time.Millisecond); err == nil {
			return ""
		}
	}
	if errors.Is(err, wsaeAccess) {
		return KillSwitch
	}
	return "questions to its own address on this PC don't get through: a VPN's kill switch (WireGuard's \"Block untunneled traffic\", OpenVPN's block-outside-dns) or a firewall blocks them, so NetShield stands back while it does"
}

// selfBlockedFor is how long selfBlockedCached's answer stands: the service
// asks Conflict before it takes its lock, and again under it, in the same
// tick; only the first asks the resolver.
const selfBlockedFor = 2 * time.Second

var selfCache struct {
	sync.Mutex
	at  time.Time
	why string
}

// selfBlockedCached is selfBlocked(Reach), asked at most every
// selfBlockedFor (a firewall that drops silently costs 0.8 s a question).
func selfBlockedCached() string {
	selfCache.Lock()
	if !selfCache.at.IsZero() && time.Since(selfCache.at) < selfBlockedFor {
		why := selfCache.why
		selfCache.Unlock()
		return why
	}
	selfCache.Unlock()
	why := selfBlocked(Reach)
	selfCache.Lock()
	selfCache.at, selfCache.why = time.Now(), why
	selfCache.Unlock()
	return why
}
