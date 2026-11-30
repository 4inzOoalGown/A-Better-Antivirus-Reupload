package netshield

// macOS's side of NetShield, the parts that are plain logic (so they're
// tested on every system): reading `scutil --dns`, and the guard's loop.
// The macOS mechanism itself is in system_darwin.go.

import (
	"bufio"
	"errors"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// MacKey is the dynamic store key (configd's) NetShield's guard holds on
// macOS: a resolver whose empty match domain matches every name, made the
// first one by configd, pointing at ABA's resolver. It's a temporary key:
// configd removes it the moment the guard's session ends, however it ended.
const MacKey = "State:/Network/Service/ABA-NetShield/DNS"

// CheckFailed is why NetShield stepped out of the way after three lookups
// through the system didn't reach it (macOS says more: see system_darwin.go).
var CheckFailed = "lookups through the system didn't reach it (see the service log)"

// GuardLog is where macOS's guard's messages go (the service sets its log).
var GuardLog = func(format string, a ...any) {}

// macResolver is one "resolver #N" of `scutil --dns`.
type macResolver struct {
	domain       string
	servers      []string
	port         int
	supplemental bool
	scoped       bool // from the "for scoped queries" part
	mdns         bool
}

// parseScutilDNS reads `scutil --dns`.
func parseScutilDNS(out string) []macResolver {
	var rs []macResolver
	var cur *macResolver
	scoped := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "DNS configuration"):
			scoped = strings.Contains(line, "scoped") || strings.Contains(line, "service-specific")
			cur = nil
			continue
		case strings.HasPrefix(line, "resolver #"):
			rs = append(rs, macResolver{scoped: scoped})
			cur = &rs[len(rs)-1]
			continue
		case cur == nil:
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case k == "domain":
			cur.domain = strings.Trim(strings.ToLower(v), ".")
		case strings.HasPrefix(k, "nameserver["):
			cur.servers = append(cur.servers, v)
		case k == "port":
			cur.port, _ = strconv.Atoi(v)
		case k == "flags":
			cur.supplemental = slices.Contains(splitList(v), "Supplemental")
		case k == "options":
			cur.mdns = slices.Contains(strings.Fields(v), "mdns")
		}
	}
	return rs
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		out = append(out, strings.TrimSpace(f))
	}
	return out
}

func (r macResolver) ours() bool { return slices.Contains(r.servers, Addr) }

func (r macResolver) addrs() []netip.AddrPort {
	port := uint16(53)
	if r.port > 0 && r.port < 65536 {
		port = uint16(r.port)
	}
	var out []netip.AddrPort
	for _, s := range r.servers {
		if a, err := netip.ParseAddr(s); err == nil && s != Addr {
			ap := netip.AddrPortFrom(a.Unmap(), port)
			if !slices.Contains(out, ap) {
				out = append(out, ap)
			}
		}
	}
	return out
}

// macUpstreams is where lookups went before NetShield: the default resolver
// (configd's for the primary network, a VPN's when it's the primary one,
// the servers set by hand in System Settings when there are), and the
// resolvers for a domain (a VPN's split DNS, /etc/resolver files): names
// under those go to their servers first. NetShield's own resolver, and the
// interface-scoped ones, are left out. The domain ones are mostly a longer
// match than NetShield's and never reach it anyway.
func macUpstreams(rs []macResolver) Upstreams {
	var u Upstreams
	for _, r := range rs {
		if r.scoped || r.mdns || r.ours() {
			continue
		}
		if r.domain == "" {
			if !r.supplemental && len(u.Default) == 0 {
				u.Default = r.addrs()
			}
			continue
		}
		if a := r.addrs(); len(a) > 0 {
			u.ByDomain = append(u.ByDomain, DomainServers{Suffix: r.domain, Servers: a})
		}
	}
	return u
}

// macConflict says why NetShield must stand back ("" when it needn't):
// another program (a VPN, a DNS app) already has a resolver for every name
// of its own. Two can't both be first.
func macConflict(rs []macResolver) string {
	for _, r := range rs {
		if !r.scoped && !r.mdns && r.domain == "" && r.supplemental && !r.ours() && len(r.servers) > 0 {
			return "a VPN or another program already sends every name to its own DNS server (" + strings.Join(r.servers, ", ") + "), so NetShield stands back"
		}
	}
	return ""
}

// macHolds reports whether `scutil --dns` shows NetShield's resolver for
// every name.
func macHolds(rs []macResolver) bool {
	for _, r := range rs {
		if !r.scoped && r.domain == "" && r.ours() {
			return true
		}
	}
	return false
}

// macSearchOrder is the order configd gives NetShield's resolver (lower
// comes first; SupplementalMatchOrders: a SearchOrder isn't used for a
// supplemental resolver). Without one it was about 102200, and a VPN that sets its
// DNS on the primary network with a SearchOrder of its own (OpenVPN 2.7's
// dns-updown: 5000, as System Settings' manual servers do) came first and
// answered every name: nothing was blocked, and NetShield said it was on
// (found in the lab). Names under a VPN's own domains are a longer match and
// still go to its servers.
const macSearchOrder = "1"

// scutilAdd is what the guard tells scutil: NetShield's resolver, for every
// name (the empty match domain), as a temporary key (gone when the session
// ends). (A key someone left is removed beforehand, in a session of its
// own: here, "remove" would answer "No such key" when there's none.)
func scutilAdd() string {
	return "d.init\n" +
		"d.add ServerAddresses * " + Addr + "\n" +
		"d.add SupplementalMatchDomains * \"\"\n" +
		"d.add SupplementalMatchOrders * # " + macSearchOrder + "\n" +
		"add " + MacKey + " temporary\n"
}

// guardLoop is the guard's whole job, given its scutil session (in: what
// it reads, out: what it prints), the service's pipe (from: EOF when the
// service is gone, or "quit"), where it tells the service it's alive (beat),
// probe (asks ABA's resolver) and inUse (configd's resolver list has it).
// It returns why it stopped; the caller then ends the scutil session,
// which takes the key out.
func guardLoop(sIn io.Writer, sOut io.Reader, from io.Reader, beat io.Writer, probe func() error, inUse func() bool, every time.Duration, misses int) (string, error) {
	// The service's side: EOF or a line "quit".
	gone := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(from)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) == "quit" {
				gone <- "asked to stop"
				return
			}
		}
		gone <- "the service is gone"
	}()
	// scutil's answers to "show": true when the key holds ABA's address,
	// false for "No such key"; closed when scutil ends.
	seen := make(chan bool, 8)
	go func() {
		defer close(seen)
		sc := bufio.NewScanner(sOut)
		for sc.Scan() {
			l := strings.TrimSpace(sc.Text())
			switch {
			case l == "0 : "+Addr:
				seen <- true
			case strings.Contains(l, "No such key"):
				seen <- false
			}
		}
	}()
	show := func(wait time.Duration) (bool, error) {
		// (An answer to an earlier "show" that came too late isn't this one's.)
		for len(seen) > 0 {
			if _, ok := <-seen; !ok {
				return false, errors.New("scutil ended")
			}
		}
		if _, err := io.WriteString(sIn, "show "+MacKey+"\n"); err != nil {
			return false, err
		}
		select {
		case v, ok := <-seen:
			if !ok {
				return false, errors.New("scutil ended")
			}
			return v, nil
		case <-time.After(wait):
			return false, errors.New("scutil didn't answer")
		}
	}

	// Switching in: only once ABA's resolver answers.
	ok := false
	for i := 0; i < 12; i++ {
		if probe() == nil {
			ok = true
			break
		}
		select {
		case why := <-gone:
			return why, nil
		case <-time.After(250 * time.Millisecond):
		}
	}
	if !ok {
		return "", errors.New("ABA's resolver doesn't answer")
	}
	if _, err := io.WriteString(sIn, scutilAdd()); err != nil {
		return "", err
	}
	if v, err := show(3 * time.Second); err != nil || !v {
		return "", errors.New("configd didn't take NetShield's resolver")
	}
	// configd has the key; "ready" once its resolver list (what lookups
	// use) has NetShield's resolver too.
	if inUse != nil {
		deadline := time.Now().Add(3 * time.Second)
		for !inUse() {
			if time.Now().After(deadline) {
				return "", errors.New("configd didn't put NetShield's resolver in its list")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	io.WriteString(beat, "ready\n")

	tick := time.NewTicker(every)
	defer tick.Stop()
	failed := 0
	for {
		select {
		case why := <-gone:
			return why, nil
		case <-tick.C:
		}
		if err := probe(); err != nil {
			failed++
			if failed >= misses {
				return "ABA's resolver stopped answering", nil
			}
			continue
		}
		failed = 0
		v, err := show(every)
		if err != nil {
			return "", err
		}
		if !v {
			return "taken out by another program", nil
		}
		if _, err := io.WriteString(beat, "ok\n"); err != nil {
			return "the service is gone", nil
		}
	}
}
