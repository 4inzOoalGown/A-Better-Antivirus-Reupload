package netshield

// Windows: one Name Resolution Policy Table rule for the namespace "." (every
// name) sends the DNS Client's lookups to ABA's resolver. It's the same
// mechanism as the miner trap's rules, VPNs' split DNS and DirectAccess; more
// specific rules (the miner trap's pool names, a VPN's company names) still
// win over it, so those keep working as before.
//
// Failing open:
//   - The rule lists the PC's own DNS servers after ABA's. When nothing
//     answers on ABA's address (the service was killed, crashed or is being
//     updated), the DNS Client moves on to them: names keep resolving,
//     unfiltered, until the service is back.
//   - The rule's registry key is volatile: Windows forgets it at every
//     restart, so a PC never starts up with a rule nobody keeps up to date.
//     The service puts it back once its resolver answers.
//   - The service takes the rule out before it stops (updates, `aba
//     netshield off`, uninstall, shutdown), and keeps its list of the PC's
//     own servers current as networks come and go.
//
// It stands back (and says so) where another program already sends every
// name somewhere (a VPN's own "." rule), and on PCs whose name rules come
// from Group Policy (a company's): there, the local rules are ignored.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/dnsclient"
)

const (
	nrptLocal  = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptPolicy = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	// The rule's name: "NETSHIELD" in hex, after ABA's prefix.
	ruleName = "{ABA0A0A0-4E45-5453-4849-454C44000001}"
	// Every NRPT rule ABA makes starts with this (the miner trap's too).
	abaPrefix   = "{ABA0A0A0-"
	ruleComment = "A Better Antivirus: NetShield. Sends DNS lookups to ABA's filter on this PC, then to this PC's own DNS servers. Removed by `aba netshield off` and `aba uninstall`, and by every restart of Windows."

	// maxFallback: how many of the PC's own servers the rule lists after ABA's.
	maxFallback = 4
)

// Supported reports whether NetShield works on this system.
func Supported() bool { return true }

// Unsupported says why it doesn't ("" when it does).
func Unsupported() string { return "" }

// Conflict says why NetShield must stand back now ("" when it needn't).
func Conflict() string {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicy, registry.ENUMERATE_SUB_KEYS); err == nil {
		subs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, s := range subs {
			if !strings.HasPrefix(strings.ToUpper(s), abaPrefix) {
				return "this PC's DNS rules come from Group Policy (a company or school manages it), so NetShield leaves its DNS alone"
			}
		}
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocal, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return ""
	}
	defer k.Close()
	subs, _ := k.ReadSubKeyNames(-1)
	for _, s := range subs {
		if strings.HasPrefix(strings.ToUpper(s), abaPrefix) {
			continue
		}
		r, err := registry.OpenKey(k, s, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _, _ := r.GetStringsValue("Name")
		r.Close()
		if slices.Contains(names, ".") {
			return "another program (a VPN, as a rule) already sends every DNS lookup to its own server, so NetShield stands back while it does"
		}
	}
	return ""
}

var (
	advapi32            = windows.NewLazySystemDLL("advapi32.dll")
	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
)

const regOptionVolatile = 0x1

// createVolatile opens parent\name, making it as a volatile key (gone at the
// next restart) when it isn't there.
func createVolatile(parent registry.Key, name string) (registry.Key, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var h syscall.Handle
	var disp uint32
	r, _, _ := procRegCreateKeyExW.Call(uintptr(parent), uintptr(unsafe.Pointer(p)), 0, 0, regOptionVolatile,
		uintptr(registry.ALL_ACCESS), 0, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&disp)))
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return registry.Key(h), nil
}

// Engage puts the rule in place (or repairs it), with fallback as the PC's
// own servers after ABA's. Idempotent; it tells Windows only when something
// changed.
func Engage(fallback []netip.Addr) (changed bool, err error) {
	servers := []string{Addr}
	for _, a := range fallback {
		if len(servers) > maxFallback {
			break
		}
		a = a.Unmap()
		if a.Zone() != "" || a.String() == Addr || slices.Contains(servers, a.String()) {
			continue // the rule takes plain addresses only
		}
		servers = append(servers, a.String())
	}
	base, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptLocal, registry.ALL_ACCESS)
	if err != nil {
		return false, fmt.Errorf("NetShield's DNS rule: %w", err)
	}
	defer base.Close()
	k, err := createVolatile(base, ruleName)
	if err != nil {
		return false, fmt.Errorf("NetShield's DNS rule: %w", err)
	}
	defer k.Close()
	str := func(v, want string) error {
		if got, _, err := k.GetStringValue(v); err == nil && got == want {
			return nil
		}
		changed = true
		return k.SetStringValue(v, want)
	}
	dword := func(v string, want uint32) error {
		if got, _, err := k.GetIntegerValue(v); err == nil && got == uint64(want) {
			return nil
		}
		changed = true
		return k.SetDWordValue(v, want)
	}
	var errs []error
	if got, _, err := k.GetStringsValue("Name"); err != nil || !slices.Equal(got, []string{"."}) {
		changed = true
		errs = append(errs, k.SetStringsValue("Name", []string{"."}))
	}
	errs = append(errs,
		str("GenericDNSServers", strings.Join(servers, ";")),
		dword("ConfigOptions", 0x8), // use GenericDNSServers for these names
		dword("Version", 2),
		str("IPSECCARestriction", ""),
		str("Comment", ruleComment),
		str("DisplayName", "A Better Antivirus NetShield"),
	)
	if changed {
		dnsclient.Refresh(false)
	}
	return changed, errors.Join(errs...)
}

// Disengage takes the rule out: lookups go straight to the PC's own servers
// again.
func Disengage() (removed bool, err error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocal, registry.ALL_ACCESS)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer k.Close()
	if err := registry.DeleteKey(k, ruleName); err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	dnsclient.Refresh(false)
	return true, nil
}

// Engaged reports whether the rule is in place, and the servers it lists.
func Engaged() (bool, string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocal+`\`+ruleName, registry.QUERY_VALUE)
	if err != nil {
		return false, ""
	}
	defer k.Close()
	s, _, _ := k.GetStringValue("GenericDNSServers")
	return true, s
}

// Discover reads the DNS servers of every network adapter that's up, in
// the order Windows prefers the adapters, and each adapter's DNS suffixes
// for names under them.
func Discover() (Upstreams, error) {
	var size uint32 = 16 << 10
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || i == 3 {
			return Upstreams{}, fmt.Errorf("reading the network adapters: %w", err)
		}
	}
	type adapter struct {
		metric   uint32
		gateway  bool
		servers  []netip.AddrPort
		suffixes []string
	}
	var ads []adapter
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		ad := adapter{metric: a.Ipv4Metric, gateway: a.FirstGatewayAddress != nil}
		if a.Ipv4Metric == 0 || (a.Ipv6Metric != 0 && a.Ipv6Metric < a.Ipv4Metric) {
			ad.metric = a.Ipv6Metric
		}
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			ip, ok := netip.AddrFromSlice(d.Address.IP())
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if ip.Is6() && strings.HasPrefix(ip.String(), "fec0:0:0:ffff:") {
				continue // Windows' placeholders for "no IPv6 DNS server"
			}
			if ip.Is6() && ip.IsLinkLocalUnicast() {
				ip = ip.WithZone(fmt.Sprint(a.Ipv6IfIndex))
			}
			ad.servers = append(ad.servers, netip.AddrPortFrom(ip, 53))
		}
		if len(ad.servers) == 0 {
			continue
		}
		if s := strings.ToLower(strings.Trim(windows.UTF16PtrToString(a.DnsSuffix), ". ")); ValidName(s) || (s != "" && !strings.Contains(s, ".")) {
			ad.suffixes = append(ad.suffixes, s)
		}
		for x := a.FirstDnsSuffix; x != nil; x = x.Next {
			s := strings.ToLower(strings.Trim(windows.UTF16ToString(x.String[:]), ". "))
			if s != "" && !slices.Contains(ad.suffixes, s) {
				ad.suffixes = append(ad.suffixes, s)
			}
		}
		ads = append(ads, ad)
	}
	// Lowest interface metric first, as Windows asks them: a VPN's tunnel
	// (metric 5 as a rule, and often no gateway address at all: WireGuard's
	// routes have no next hop) before Wi-Fi or Ethernet. Same metric: the one
	// with a gateway first.
	sort.SliceStable(ads, func(i, j int) bool {
		if ads[i].metric != ads[j].metric {
			return ads[i].metric < ads[j].metric
		}
		return ads[i].gateway && !ads[j].gateway
	})
	var u Upstreams
	for _, ad := range ads {
		// An adapter's link-local IPv6 servers last (a router's or a VM
		// host's that often never answers): Windows asks IPv4 ones first too.
		sort.SliceStable(ad.servers, func(i, j int) bool {
			return !ad.servers[i].Addr().IsLinkLocalUnicast() && ad.servers[j].Addr().IsLinkLocalUnicast()
		})
		for _, sv := range ad.servers {
			if !slices.Contains(u.Default, sv) {
				u.Default = append(u.Default, sv)
			}
		}
		for _, s := range ad.suffixes {
			u.ByDomain = append(u.ByDomain, DomainServers{Suffix: s, Servers: ad.servers})
		}
	}
	return u, nil
}

// FailOpenGuard is what keeps lookups working if ABA's service dies: on
// Windows, the rule's fallback servers and its volatile key (nothing to
// install).
func FailOpenGuard() string {
	return "the rule lists this PC's own DNS servers after ABA's, and Windows forgets it at every restart"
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
