package netshield

// Linux: systemd-resolved. A drop-in (paths.NetShieldDropIn) makes ABA's
// resolver the global DNS server for every name ("Domains=~."). Names under a
// network's own routing domains (a VPN's company names, from NetworkManager or
// networkd) still go straight to that network's servers, as resolved always
// does: more specific wins.
//
// Failing open: the drop-in lives under /run (gone at every restart), and
// the service unit's ExecStopPost takes it out whenever the service stops,
// however it stopped (killed, crashed, updated), with the system's own tools
// only. resolved then uses the networks' servers as before. NetShield doesn't
// switch on until the installed unit has that guard.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/godbus/dbus/v5"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

const resolvedUplinks = "/run/systemd/resolve/resolv.conf"

// Supported reports whether NetShield works on this system.
func Supported() bool { return Unsupported() == "" }

// Unsupported says why it doesn't ("" when it does).
func Unsupported() string {
	if _, err := os.Stat(resolvedUplinks); err != nil {
		return "NetShield needs systemd-resolved, which isn't running on this computer"
	}
	// Every program must ask resolved: /etc/resolv.conf has to be its stub
	// (nss-resolve alone isn't enough: Go programs, static ones and others
	// read /etc/resolv.conf and ask what it names directly).
	if t, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil && t == "/run/systemd/resolve/stub-resolv.conf" {
		return ""
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		only := true
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && f[0] == "nameserver" && f[1] != "127.0.0.53" && f[1] != "127.0.0.54" {
				only = false
			}
		}
		if only && (bytes.Contains(b, []byte("127.0.0.53")) || bytes.Contains(b, []byte("127.0.0.54"))) {
			return ""
		}
	}
	return "programs on this computer don't all look names up through systemd-resolved (/etc/resolv.conf isn't its stub), so NetShield can't filter them"
}

// Conflict says why NetShield must stand back now ("" when it needn't):
// resolved set to encrypt DNS (DNS over TLS: it would try TLS to ABA's
// resolver, and every lookup would fail; or, "opportunistic", fall back to
// plain DNS without telling you), or to require DNSSEC (ABA's own answers
// aren't signed, so resolved would reject them and NetShield's check fails).
func Conflict() string {
	st, err := resolvedState()
	if err != nil {
		return ""
	}
	if v := st.dot; v == "yes" || v == "opportunistic" {
		return "systemd-resolved encrypts DNS here (DNSOverTLS=" + v + "), and NetShield would undo that, so it stands back"
	}
	for _, l := range st.links {
		if l.defaultRoute && (l.dot == "yes" || l.dot == "opportunistic") {
			return "a network here encrypts its DNS (DNS over TLS on " + l.name + "), and NetShield would undo that, so it stands back"
		}
	}
	if v := st.dnssec; v == "yes" || v == "allow-downgrade" {
		return "systemd-resolved checks DNSSEC here (DNSSEC=" + v + "), which rejects NetShield's answers, so it stands back"
	}
	return ""
}

// resolved is what systemd-resolved says about itself (org.freedesktop.resolve1).
type resolved struct {
	dot, dnssec string
	global      []netip.AddrPort // the whole system's servers (ABA's left out)
	links       []*resolvedLink
}

type resolvedLink struct {
	index        int32
	name         string
	defaultRoute bool
	dot          string
	servers      []netip.AddrPort
	domains      []string // routing and search domains ("." for ~.)
}

func resolvedState() (*resolved, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, err
	}
	mgr := conn.Object("org.freedesktop.resolve1", "/org/freedesktop/resolve1")
	get := func(o dbus.BusObject, iface, prop string) (dbus.Variant, error) {
		return o.GetProperty(iface + "." + prop)
	}
	st := &resolved{}
	if v, err := get(mgr, "org.freedesktop.resolve1.Manager", "DNSOverTLS"); err == nil {
		st.dot, _ = v.Value().(string)
	}
	if v, err := get(mgr, "org.freedesktop.resolve1.Manager", "DNSSEC"); err == nil {
		st.dnssec, _ = v.Value().(string)
	}
	var dnsList []struct {
		Index  int32
		Family int32
		Addr   []byte
	}
	v, err := get(mgr, "org.freedesktop.resolve1.Manager", "DNS")
	if err != nil {
		return nil, err
	}
	if err := dbus.Store([]any{v.Value()}, &dnsList); err != nil {
		return nil, err
	}
	var doms []struct {
		Index int32
		Name  string
		Route bool
	}
	if v, err := get(mgr, "org.freedesktop.resolve1.Manager", "Domains"); err == nil {
		dbus.Store([]any{v.Value()}, &doms)
	}
	links := map[int32]*resolvedLink{}
	link := func(i int32) *resolvedLink {
		if l, ok := links[i]; ok {
			return l
		}
		l := &resolvedLink{index: i}
		var path dbus.ObjectPath
		if mgr.Call("org.freedesktop.resolve1.Manager.GetLink", 0, i).Store(&path) == nil {
			lo := conn.Object("org.freedesktop.resolve1", path)
			if v, err := get(lo, "org.freedesktop.resolve1.Link", "DefaultRoute"); err == nil {
				l.defaultRoute, _ = v.Value().(bool)
			}
			if v, err := get(lo, "org.freedesktop.resolve1.Link", "DNSOverTLS"); err == nil {
				l.dot, _ = v.Value().(string)
			}
		}
		if ifc, err := net.InterfaceByIndex(int(i)); err == nil {
			l.name = ifc.Name
		}
		links[i] = l
		st.links = append(st.links, l)
		return l
	}
	for _, d := range dnsList {
		a, ok := netip.AddrFromSlice(d.Addr)
		if !ok || a.String() == Addr {
			continue
		}
		ap := netip.AddrPortFrom(a.Unmap(), 53)
		if d.Index == 0 {
			st.global = append(st.global, ap)
			continue
		}
		if a.Is6() && a.IsLinkLocalUnicast() {
			ap = netip.AddrPortFrom(a.WithZone(fmt.Sprint(d.Index)), 53)
		}
		l := link(d.Index)
		l.servers = append(l.servers, ap)
	}
	for _, d := range doms {
		if d.Index == 0 {
			continue
		}
		name := strings.Trim(strings.ToLower(d.Name), ".")
		if name == "" {
			name = "."
		}
		l := link(d.Index)
		l.domains = append(l.domains, name)
	}
	return st, nil
}
func dropIn() string {
	return "# A Better Antivirus: NetShield. Sends DNS lookups to ABA's filter on this\n" +
		"# computer, which asks this computer's own DNS servers. Removed whenever ABA's\n" +
		"# service stops, by `aba netshield off`, `aba uninstall`, and every restart.\n" +
		"# The empty DNS= first: a DNS server set for the whole system (resolved.conf)\n" +
		"# would otherwise come before ABA's. NetShield asks it instead.\n" +
		"[Resolve]\nDNS=\nDNS=" + Addr + "\nDomains=~.\n"
}

// Engage puts the drop-in in place (or repairs it).
func Engage(fallback []netip.Addr) (bool, error) {
	if !svcctl.HasNetShieldGuard() {
		return false, errors.New("the service unit doesn't take NetShield out when it stops yet (reinstall or update ABA)")
	}
	want := dropIn()
	if b, err := os.ReadFile(paths.NetShieldDropIn); err == nil && string(b) == want {
		if fi, err := os.Stat(paths.NetShieldDropIn); err == nil && fi.Mode().Perm()&0o044 == 0o044 {
			return false, nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(paths.NetShieldDropIn), 0o755); err != nil {
		return false, err
	}
	tmp := paths.NetShieldDropIn + ".part"
	if err := os.WriteFile(tmp, []byte(want), 0o644); err != nil {
		return false, err
	}
	// systemd-resolved runs as a user of its own, and the service's umask
	// is 077: say who may read it, explicitly.
	os.Chmod(filepath.Dir(paths.NetShieldDropIn), 0o755)
	os.Chmod(tmp, 0o644)
	if err := os.Rename(tmp, paths.NetShieldDropIn); err != nil {
		return false, err
	}
	return true, reloadResolved(false)
}

// Disengage takes it out.
func Disengage() (bool, error) {
	err := os.Remove(paths.NetShieldDropIn)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, reloadResolved(true)
}

// reloadResolved has resolved read its settings again. Switching in: a
// reload where resolved can (systemd 253 and later; its cache is kept), a
// restart where it can't. Taking out (out): a restart, always: a reload
// doesn't drop a global domain that's gone from its settings (systemd 262
// kept "~." after the drop-in was removed). A restart keeps what VPNs and
// DHCP told resolved: it saves its networks' settings under /run and reads
// them back (checked on Ubuntu 24.04 and Fedora 45).
func reloadResolved(out bool) error {
	verb := "try-restart"
	if !out && canReload() {
		verb = "reload"
	}
	o, err := exec.Command("systemctl", verb, "systemd-resolved.service").CombinedOutput()
	if err != nil {
		return errors.New("telling systemd-resolved: " + strings.TrimSpace(string(o)))
	}
	exec.Command("resolvectl", "flush-caches").Run()
	return nil
}

func canReload() bool {
	out, err := exec.Command("systemctl", "show", "-p", "CanReload", "--value", "systemd-resolved.service").Output()
	return err == nil && strings.TrimSpace(string(out)) == "yes"
}

// Engaged reports whether the drop-in is there.
func Engaged() (bool, string) {
	if _, err := os.Stat(paths.NetShieldDropIn); err != nil {
		return false, ""
	}
	return true, Addr
}

// Discover reads where lookups went before NetShield: the servers set for
// the whole system (in resolved.conf, which NetShield's drop-in sets aside,
// and resolved's own global ones), then the servers of every network that's
// a default route for names (resolved's DefaultRoute). A network's own
// domains go to that network's servers first (a VPN's company names); a
// network that only serves its own domains (a split VPN) is never asked
// about anything else. Without resolved's D-Bus interface: its uplinks file.
func Discover() (Upstreams, error) {
	var u Upstreams
	add := func(l *[]netip.AddrPort, a netip.AddrPort) {
		if a.Addr().String() != Addr && !slices.Contains(*l, a) {
			*l = append(*l, a)
		}
	}
	confs := []string{"/etc/systemd/resolved.conf"}
	for _, d := range []string{"/etc/systemd/resolved.conf.d", "/run/systemd/resolved.conf.d", "/usr/lib/systemd/resolved.conf.d"} {
		m, _ := filepath.Glob(filepath.Join(d, "*.conf"))
		confs = append(confs, m...)
	}
	for _, c := range confs {
		if c == paths.NetShieldDropIn {
			continue
		}
		for _, a := range confServers(c) {
			add(&u.Default, a)
		}
	}
	if st, err := resolvedState(); err == nil {
		for _, a := range st.global {
			add(&u.Default, a)
		}
		for _, l := range st.links {
			if len(l.servers) == 0 {
				continue
			}
			if l.defaultRoute {
				for _, a := range l.servers {
					add(&u.Default, a)
				}
			}
			for _, d := range l.domains {
				if d != "." {
					u.ByDomain = append(u.ByDomain, DomainServers{Suffix: d, Servers: l.servers})
				}
			}
		}
		return u, nil
	}
	f, err := os.Open(resolvedUplinks)
	if err != nil {
		return u, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 2 || fl[0] != "nameserver" {
			continue
		}
		if a, ok := parseServer(fl[1]); ok {
			add(&u.Default, a)
		}
	}
	return u, sc.Err()
}

// confServers reads the DNS= lines of a resolved.conf file (an empty DNS=
// forgets the ones before it, as resolved does).
func confServers(path string) []netip.AddrPort {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		v, ok := strings.CutPrefix(l, "DNS=")
		if !ok {
			continue
		}
		if strings.TrimSpace(v) == "" {
			out = nil
			continue
		}
		for _, f := range strings.Fields(v) {
			if a, ok := parseServer(f); ok {
				out = append(out, a)
			}
		}
	}
	return out
}

// parseServer reads "1.1.1.1", "1.1.1.1:5353", "[::1]:53", "1.1.1.1#name",
// "fe80::1%eth0".
func parseServer(s string) (netip.AddrPort, bool) {
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53), true
	}
	return netip.AddrPort{}, false
}

// FailOpenGuard says what keeps lookups working if ABA's service dies.
func FailOpenGuard() string {
	return "the service's ExecStopPost takes NetShield's resolved setting out whenever the service stops (and systemd stops a service that hangs: WatchdogSec), and it lives under /run (gone at every restart)"
}

// Lost says why the switch went away by itself ("" here: only macOS's
// guard can end on its own).
func Lost() string { return "" }

// PrepareAddr and ReleaseAddr: the loopback address is always there.
func PrepareAddr(a netip.Addr) error         { return nil }
func ReleaseAddr(a netip.Addr) (bool, error) { return false, nil }

// RunGuard is macOS's guard process.
func RunGuard() error { return errors.New("only on macOS") }

var macSays map[string]string
