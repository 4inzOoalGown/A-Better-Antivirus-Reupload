// Package netshield is NetShield: ABA's DNS filter. With it on, every name
// lookup on the PC goes through a small resolver in ABA's service (on the
// miner trap's loopback address, Addr), which answers names on the block
// lists the person switched on with 0.0.0.0 / :: and hands every other
// question, unchanged, to the DNS servers the PC was already using.
//
// The block lists are public, well-maintained lists (catalog.go), fetched
// over HTTPS from pinned addresses once a day and kept, as hashes only, in
// ABA's admin-only data folder (store.go). They're never inside the program:
// lists of malware names inside an exe are what antivirus engines look for
// (the miner trap's lesson, v0.10.0).
//
// Lookups (set.go) are a binary search in one sorted array of 64-bit hashes
// of every listed name, a few per question (the name and each name above
// it): about 9 bytes a name, a microsecond a question.
//
// How the PC's lookups reach the resolver, and how they stop reaching it the
// moment ABA isn't there to answer, is per system (system_*.go and
// docs/netshield.md): "fail open" is the rule everywhere. A NetShield that's
// down means names resolve as if it had never been on, never that they stop
// resolving.
package netshield

import (
	"slices"
	"strings"
)

// Addr is where the resolver listens: the miner trap's loopback address
// (minertrap.Addr; a test in the service keeps them the same), whose DNS
// listener the two share. Not imported from there: the desktop app reads
// this package, and stays clear of the miner trap's.
const Addr = "127.97.98.97"

// Source is one public block list.
type Source struct {
	ID      string   // file name in the data folder
	Name    string   // the list's own name
	URLs    []string // where it's fetched, in order (HTTPS only; the first that works)
	Home    string   // the project's page
	License string   // SPDX ID
	// MinEntries and MaxEntries bound a sane copy: a list that comes back
	// much smaller or bigger than it ever is was cut short, or is something
	// else (a captive portal's page, a mirror's error).
	MinEntries, MaxEntries int
}

// Category is one switch: what the person picks.
type Category struct {
	ID     string
	Label  string
	Says   string // one sentence: what it blocks
	Caveat string // what to know before switching it on ("" if nothing)
	// Warn: a few words next to its switch in the terminal setup and the
	// app's welcome tour, where the caveat isn't shown ("" if nothing).
	Warn        string
	Default     bool // on for a new install (setup's Recommended)
	Recommended bool
	Sources     []Source
}

// hagezi is a HaGeZi list in "domains, no subdomains" form: each line a
// name, which blocks it and every name under it. GitHub first, jsDelivr's
// copy of the same repository second.
func hagezi(file, name string, min, max int) Source {
	p := "hagezi/dns-blocklists/main/wildcard/" + file + "-onlydomains.txt"
	return Source{
		ID: "hagezi-" + file, Name: "HaGeZi " + name,
		URLs: []string{
			"https://raw.githubusercontent.com/" + p,
			"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/" + file + "-onlydomains.txt",
		},
		Home: "https://github.com/hagezi/dns-blocklists", License: "GPL-3.0",
		MinEntries: min, MaxEntries: max,
	}
}

// Categories is every switch, in the order shown. Their IDs are what the
// config, the CLI (`aba netshield lists ads on`), Setup (/NETSHIELD=) and the
// app use: never rename one.
//
// Every list is HaGeZi's (github.com/hagezi/dns-blocklists, GPL-3.0): one
// maintainer, updated several times a day, with an allowlist process that
// keeps false blocks rare, and all in the same plain format. ABA never ships
// or changes them: each PC fetches them itself, from the maintainer.
var Categories = []Category{
	{ID: "malware", Label: "Malware, phishing & scams", Default: true, Recommended: true,
		Says:    "Sites that spread malware, steal logins, or run scams and fake shops. Adds to Defender's SmartScreen: it also covers programs that aren't browsers.",
		Sources: []Source{hagezi("tif", "Threat Intelligence Feeds", 100_000, 4_000_000), hagezi("fake", "Fake", 1_000, 200_000)}},
	{ID: "ads", Label: "Ads & trackers", Default: true, Recommended: true,
		Says:    "Ad servers, pop-ups, trackers and analytics, in browsers and in apps.",
		Caveat:  "A site that won't work without its ads may break: unblock it with one click.",
		Sources: []Source{hagezi("multi", "Multi NORMAL", 50_000, 1_500_000), hagezi("popupads", "Pop-Up Ads", 5_000, 600_000)}},
	{ID: "telemetry", Label: "Device telemetry",
		Says:    "What Windows, Office, Apple and smart TVs report about you to their makers.",
		Caveat:  "Some Microsoft and Apple features that rely on it may stop working.",
		Sources: []Source{hagezi("native.winoffice", "Microsoft Tracker", 50, 20_000), hagezi("native.apple", "Apple Tracker", 10, 10_000), hagezi("native.amazon", "Amazon Tracker", 10, 10_000), hagezi("native.samsung", "Samsung Tracker", 10, 10_000), hagezi("native.lgwebos", "LG webOS Tracker", 10, 10_000)}},
	{ID: "adult", Label: "Adult content (NSFW)",
		Says:    "Pornography and other adult sites.",
		Sources: []Source{hagezi("nsfw", "NSFW", 20_000, 2_000_000)}},
	{ID: "gambling", Label: "Gambling",
		Says:    "Betting, casino and lottery sites.",
		Sources: []Source{hagezi("gambling", "Gambling", 50_000, 4_000_000)}},
	{ID: "social", Label: "Social media",
		Says:    "Facebook, Instagram, TikTok, X, Snapchat and other social networks.",
		Caveat:  "Blocks their apps too. A server your phone alerts use stays open.",
		Sources: []Source{hagezi("social", "Social Networks", 1_000, 100_000)}},
	{ID: "piracy", Label: "Piracy",
		Says:    "Pirated software, film and music sites, where cracked programs often carry malware.",
		Sources: []Source{hagezi("anti.piracy", "Anti-Piracy", 5_000, 600_000)}},
	{ID: "bypass", Label: "DNS bypass (encrypted DNS, VPNs, proxies)",
		Says:    "Services that let browsers and apps skip NetShield: public encrypted DNS, free VPNs and proxies, Tor.",
		Caveat:  "Can stop your own VPN app from connecting or signing in (it blocks VPN providers' sites), and iCloud Private Relay. Use a VPN? Leave this off, or unblock your VPN's site in Lately blocked.",
		Warn:    "can stop VPN apps",
		Sources: []Source{hagezi("doh-vpn-proxy-bypass", "Encrypted DNS/VPN/Tor/Proxy Bypass", 2_000, 200_000)}},
}

// SaysHere is what c says on this system (a Mac has no Defender).
func (c Category) SaysHere() string {
	if s, ok := macSays[c.ID]; ok {
		return s
	}
	return c.Says
}

// CategoryByID finds a category.
func CategoryByID(id string) (Category, bool) {
	for _, c := range Categories {
		if c.ID == id {
			return c, true
		}
	}
	return Category{}, false
}

// DefaultCategories is what a new install switches on.
func DefaultCategories() []string {
	var out []string
	for _, c := range Categories {
		if c.Default {
			out = append(out, c.ID)
		}
	}
	return out
}

// ParseCategories reads a list like "malware,ads" (Setup's /NETSHIELD=, the
// CLI's --netshield). "default" or "recommended" is DefaultCategories, "all"
// is every one; "off" or "" is none. Unknown IDs are an error. The result is
// in catalog order, each once.
func ParseCategories(s string) ([]string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", "off", "none", "0", "false":
		return []string{}, nil
	case "default", "recommended", "on", "1", "true":
		return DefaultCategories(), nil
	case "all":
		var out []string
		for _, c := range Categories {
			out = append(out, c.ID)
		}
		return out, nil
	}
	want := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := CategoryByID(p); !ok {
			return nil, &unknownCategory{p}
		}
		want[p] = true
	}
	return NormalizeCategories(keys(want)), nil
}

type unknownCategory struct{ id string }

func (e *unknownCategory) Error() string {
	var ids []string
	for _, c := range Categories {
		ids = append(ids, c.ID)
	}
	return "no NetShield list called " + quote(e.id) + " (there are: " + strings.Join(ids, ", ") + ")"
}

func quote(s string) string {
	if len(s) > 40 {
		s = s[:40] + "…"
	}
	return `"` + s + `"`
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// NormalizeCategories keeps the known IDs of ids, in catalog order, once.
func NormalizeCategories(ids []string) []string {
	out := []string{}
	for _, c := range Categories {
		if slices.Contains(ids, c.ID) {
			out = append(out, c.ID)
		}
	}
	return out
}

// catIndex is a category's bit in Set.cats (at most 8 categories).
func catIndex(id string) int {
	for i, c := range Categories {
		if c.ID == id {
			return i
		}
	}
	return -1
}

// Mask is the bits of the categories ids.
func Mask(ids []string) uint8 {
	var m uint8
	for _, id := range ids {
		if i := catIndex(id); i >= 0 {
			m |= 1 << i
		}
	}
	return m
}

// CategoryOfBit is the ID of the lowest category bit in m.
func CategoryOfBit(m uint8) string {
	for i := range Categories {
		if m&(1<<i) != 0 {
			return Categories[i].ID
		}
	}
	return ""
}
