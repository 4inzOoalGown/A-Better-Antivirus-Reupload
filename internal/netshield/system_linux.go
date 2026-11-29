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
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/minertrap"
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
	// Programs must be using it: /etc/resolv.conf is resolved's stub (or its
	// list), or the system looks names up through nss-resolve.
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		if bytes.Contains(b, []byte("127.0.0.53")) || bytes.Contains(b, []byte("127.0.0.54")) {
			return ""
		}
	}
	if t, err := filepath.EvalSymlinks("/etc/resolv.conf"); err == nil && strings.HasPrefix(t, "/run/systemd/resolve/") {
		return ""
	}
	if b, err := os.ReadFile("/etc/nsswitch.conf"); err == nil && bytes.Contains(b, []byte("resolve")) {
		return ""
	}
	return "programs on this computer don't look names up through systemd-resolved (/etc/resolv.conf doesn't point at it), so NetShield can't filter them"
}

// Conflict says why NetShield must stand back now ("" when it needn't).
func Conflict() string { return "" }

func dropIn() string {
	return "# A Better Antivirus: NetShield. Sends DNS lookups to ABA's filter on this\n" +
		"# computer, which asks this computer's own DNS servers. Removed whenever ABA's\n" +
		"# service stops, by `aba netshield off`, `aba uninstall`, and every restart.\n" +
		"[Resolve]\nDNS=" + minertrap.Addr + "\nDomains=~.\n"
}

// Engage puts the drop-in in place (or repairs it).
func Engage(fallback []netip.Addr) (bool, error) {
	if !svcctl.HasNetShieldGuard() {
		return false, errors.New("the service unit doesn't take NetShield out when it stops yet (reinstall or update ABA)")
	}
	want := dropIn()
	if b, err := os.ReadFile(paths.NetShieldDropIn); err == nil && string(b) == want {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(paths.NetShieldDropIn), 0o755); err != nil {
		return false, err
	}
	tmp := paths.NetShieldDropIn + ".part"
	if err := os.WriteFile(tmp, []byte(want), 0o644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, paths.NetShieldDropIn); err != nil {
		return false, err
	}
	return true, reloadResolved()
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
	return true, reloadResolved()
}

func reloadResolved() error {
	out, err := exec.Command("systemctl", "try-reload-or-restart", "systemd-resolved.service").CombinedOutput()
	if err != nil {
		return errors.New("restarting systemd-resolved: " + strings.TrimSpace(string(out)))
	}
	exec.Command("resolvectl", "flush-caches").Run()
	return nil
}

// Engaged reports whether the drop-in is there.
func Engaged() (bool, string) {
	if _, err := os.Stat(paths.NetShieldDropIn); err != nil {
		return false, ""
	}
	return true, minertrap.Addr
}

// Discover reads the DNS servers resolved knows of (its uplinks file lists
// every one, global then per network), without ABA's own.
func Discover() (Upstreams, error) {
	f, err := os.Open(resolvedUplinks)
	if err != nil {
		return Upstreams{}, err
	}
	defer f.Close()
	var u Upstreams
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) < 2 || fl[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(fl[1])
		if err != nil || a.String() == minertrap.Addr {
			continue
		}
		u.Default = append(u.Default, netip.AddrPortFrom(a, 53))
	}
	return u, sc.Err()
}

// FailOpenGuard says what keeps lookups working if ABA's service dies.
func FailOpenGuard() string {
	return "the service's ExecStopPost takes NetShield's resolved setting out whenever the service stops, and it lives under /run (gone at every restart)"
}
