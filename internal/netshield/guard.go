package netshield

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// Two lists keep NetShield from breaking the PC, whatever a block list says.
//
// criticalNames: a block list that lists one of these names itself is
// broken (no honest list blocks all of Windows Update or GitHub), and is
// refused whole; the last good copy stays in use.
//
// protectedNames: never blocked, nor anything under them, even when a list
// names them. What keeps the PC updated, activated and able to tell it's
// online, what Defender and SmartScreen ask, and what ABA itself needs
// (its updates, these lists, phone alerts: see Protect).
var criticalNames = map[string]string{
	"microsoft.com":                        "Microsoft",
	"windows.com":                          "Windows",
	"windowsupdate.com":                    "Windows Update",
	"update.microsoft.com":                 "Windows Update",
	"windowsupdate.microsoft.com":          "Windows Update",
	"live.com":                             "Microsoft accounts",
	"microsoftonline.com":                  "Microsoft sign-in",
	"msftconnecttest.com":                  "Windows' internet check",
	"msftncsi.com":                         "Windows' internet check",
	"apple.com":                            "Apple",
	"icloud.com":                           "iCloud",
	"mesu.apple.com":                       "Apple software update",
	"swscan.apple.com":                     "Apple software update",
	"google.com":                           "Google",
	"gstatic.com":                          "Google",
	"github.com":                           "GitHub (ABA's updates)",
	"githubusercontent.com":                "GitHub (ABA's updates)",
	"objects.githubusercontent.com":        "GitHub (ABA's updates)",
	"release-assets.githubusercontent.com": "GitHub (ABA's updates)",
	"raw.githubusercontent.com":            "GitHub (these lists)",
	"jsdelivr.net":                         "jsDelivr (these lists)",
	"cdn.jsdelivr.net":                     "jsDelivr (these lists)",
	"ntfy.sh":                              "phone alerts",
	"cloudflare.com":                       "Cloudflare",
	"akamaihd.net":                         "Akamai",
	"cloudfront.net":                       "Amazon CloudFront",
	"amazonaws.com":                        "Amazon Web Services",
	"azureedge.net":                        "Azure",
	"digicert.com":                         "certificate checks",
	"letsencrypt.org":                      "certificate checks",
	"ubuntu.com":                           "Ubuntu updates",
	"debian.org":                           "Debian updates",
	"fedoraproject.org":                    "Fedora updates",
}

// critical says why name may never be on a list ("" if it may).
func critical(name string) string { return criticalNames[name] }

var protectedNames = []string{
	// Windows Update, Microsoft Store downloads, activation and licensing
	"windowsupdate.com", "update.microsoft.com", "windowsupdate.microsoft.com",
	"delivery.mp.microsoft.com", "dl.delivery.mp.microsoft.com", "download.microsoft.com",
	"sls.microsoft.com", "licensing.mp.microsoft.com", "displaycatalog.mp.microsoft.com",
	"login.live.com", "login.microsoftonline.com", "crl.microsoft.com", "ocsp.msocsp.com",
	"go.microsoft.com", "fe2.update.microsoft.com",
	// Defender, SmartScreen: NetShield is there to add to them
	"wd.microsoft.com", "wdcp.microsoft.com", "wdcpalt.microsoft.com", "definitionupdates.microsoft.com",
	"smartscreen.microsoft.com", "smartscreen-prod.microsoft.com", "checkappexec.microsoft.com", "urs.microsoft.com",
	// "Am I online?" checks, on every system (captive portals rely on them)
	"msftconnecttest.com", "msftncsi.com", "captive.apple.com", "connectivitycheck.gstatic.com",
	"clients3.google.com", "detectportal.firefox.com", "nmcheck.gnome.org", "network-test.debian.org",
	"connectivity-check.ubuntu.com",
	// Apple software update, activation and certificate checks
	"swscan.apple.com", "swdist.apple.com", "swcdn.apple.com", "mesu.apple.com", "gdmf.apple.com",
	"updates.cdn-apple.com", "albert.apple.com", "gs.apple.com", "ocsp.apple.com", "ocsp2.apple.com",
	"valid.apple.com", "crl.apple.com", "osrecovery.apple.com", "oscdn.apple.com", "appldnld.apple.com",
	// certificate checks
	"digicert.com", "letsencrypt.org", "lencr.org", "sectigo.com", "globalsign.com",
	// clocks (a wrong clock breaks every HTTPS site and sign-in)
	"time.windows.com", "time.apple.com", "time.euro.apple.com", "pool.ntp.org", "ntp.ubuntu.com", "time.cloudflare.com",
	"time.google.com", "time.nist.gov",
	// Windows Update's peer delivery
	"dsp.mp.microsoft.com", "do.dsp.mp.microsoft.com",
	// Linux packages and app stores
	"archive.ubuntu.com", "security.ubuntu.com", "ports.ubuntu.com", "ppa.launchpadcontent.net", "deb.debian.org",
	"security.debian.org", "dl.fedoraproject.org", "mirrors.fedoraproject.org", "download.fedoraproject.org",
	"mirror.centos.org", "snapcraft.io", "snapcraftcontent.com", "flathub.org", "dl.flathub.org",
	// ABA: its updates, these lists, its phone alerts and canary tokens
	"github.com", "api.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
	"raw.githubusercontent.com", "cdn.jsdelivr.net", "ntfy.sh", "canarytokens.org", "canarytokens.com",
}

var protect struct {
	sync.RWMutex
	extra []string
}

// Protect adds names that must never be blocked on this PC: the servers its
// phone alerts go to (a Discord webhook's discord.com, a mail server, an ntfy
// server of its own), which the Social media list would otherwise block.
// Each call replaces the last one's names. Hosts may be given as URLs or
// host:port.
func Protect(hosts []string) {
	var out []string
	for _, h := range hosts {
		if n := hostOf(h); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	protect.Lock()
	protect.extra = out
	protect.Unlock()
}

func hostOf(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		}
	} else if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if !ValidName(s) {
		return ""
	}
	return s
}

// Protected reports whether name is never blocked, and under which name.
func Protected(name string) (bool, string) {
	for _, p := range protectedNames {
		if Under(name, p) {
			return true, p
		}
	}
	protect.RLock()
	defer protect.RUnlock()
	for _, p := range protect.extra {
		if Under(name, p) {
			return true, p
		}
	}
	return false, ""
}

// ProtectedNames is the fixed list, for the docs and `aba netshield lists`.
func ProtectedNames() []string { return slices.Clone(protectedNames) }

// ParseSite reads a site someone typed or pasted for the allowlist: a name,
// or an address with one in it ("https://www.example.com/page").
func ParseSite(s string) (string, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 && !strings.Contains(s[i:], ".") {
		s = s[:i]
	}
	s = strings.TrimSuffix(strings.TrimPrefix(s, "*."), ".")
	if !ValidName(s) {
		return "", fmt.Errorf("%s isn't a site's name (like example.com)", quote(s))
	}
	return s, nil
}
