package autopsy

// Where a stealer sends what it took, from what's in its own memory.
//
// Only generic shapes are looked for, the ones nearly every stealer uses to
// get its haul out: a Telegram bot (its token), a Discord webhook, and plain
// web addresses. No per-family config parsing: that's a signature, one
// family at a time, and stealers change faster than signatures do.
//
// A frozen stealer's memory holds what it collected, too: your cookies, the
// sites in your history. So a plain web address found only in its memory may
// well be yours, not the attacker's. Addresses that are also in its program
// file on disk (which can't hold your data) and addresses of bare IP numbers
// are the attacker's; the rest are listed as found, and kept out of anything
// meant to be shared (see Shareable).

import (
	"bytes"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
)

// Kinds of address.
const (
	KindTelegram = "telegram-bot"
	KindDiscord  = "discord-webhook"
	KindURL      = "url"
	KindConn     = "connection"
)

// maxPerKind caps how many of each kind are kept.
const maxPerKind = 100

// Scanner finds addresses in chunks of memory (or a file), fed in order.
type Scanner struct {
	found map[string]string // value -> kind
	order []string
	count map[string]int
	tail  []byte // the end of the previous chunk, so a match across chunks isn't missed
	// edge are matches that ran up to the end of the last chunk: the next
	// chunk may go on with more of them (a webhook's token cut in two). They
	// count only once it's clear they don't (see Feed, Break, Found).
	edge []match
}

type match struct{ kind, v string }

// NewScanner makes an empty scanner.
func NewScanner() *Scanner {
	return &Scanner{found: map[string]string{}, count: map[string]int{}}
}

// overlap is how much of a chunk is carried into the next: longer than any
// address read, UTF-16 included (an address is read for at most maxURL+1
// characters, so one that reached a chunk's end starts within it).
const overlap = 2 * (maxURL + 64)

// webhookTokenLen is how long a Discord webhook's token is.
const webhookTokenLen = 68

// maxURL is the longest web address kept.
const maxURL = 300

var (
	httpA    = []byte("http")
	tokenA   = []byte(":AA")
	httpA16  = utf16le("http")
	tokenA16 = utf16le(":AA")
)

func utf16le(s string) []byte {
	b := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		b = append(b, s[i], 0)
	}
	return b
}

// Feed scans one more chunk. The chunks of one region of memory are fed in
// order; between regions, call Break.
func (s *Scanner) Feed(chunk []byte) {
	buf := chunk
	if len(s.tail) > 0 {
		buf = append(append(make([]byte, 0, len(s.tail)+len(chunk)), s.tail...), chunk...)
	}
	start := len(s.tail) // only matches that end in the new part are new
	held := s.edge
	s.edge = nil
	got := s.scan(buf, start)
	// What reached the last chunk's end counts now, unless this chunk went on
	// with more of it (then the longer one was found instead).
	for _, e := range held {
		longer := false
		for _, m := range got {
			longer = longer || (m.kind == e.kind && len(m.v) > len(e.v) && strings.HasPrefix(m.v, e.v))
		}
		if !longer {
			s.add(e.kind, e.v)
		}
	}
	if len(buf) > overlap {
		s.tail = append(s.tail[:0], buf[len(buf)-overlap:]...)
	} else {
		s.tail = append(s.tail[:0], buf...)
	}
}

// Break says the next chunk doesn't follow on from the last.
func (s *Scanner) Break() {
	s.settle()
	s.tail = s.tail[:0]
}

// settle counts the matches held at the last chunk's end: nothing follows.
func (s *Scanner) settle() {
	for _, e := range s.edge {
		s.add(e.kind, e.v)
	}
	s.edge = nil
}

// scan finds the matches in b that end after newFrom, and returns those it
// found (not the ones held at its end).
func (s *Scanner) scan(b []byte, newFrom int) (got []match) {
	for _, a := range []struct {
		anchor []byte
		wide   bool
		fn     func(b []byte, at int, wide bool) (string, string, int)
	}{{httpA, false, urlAt}, {tokenA, false, tokenAt}, {httpA16, true, urlAt}, {tokenA16, true, tokenAt}} {
		for off := 0; ; {
			i := bytes.Index(b[off:], a.anchor)
			if i < 0 {
				break
			}
			at := off + i
			off = at + 1
			kind, v, end := a.fn(b, at, a.wide)
			if v == "" || end < newFrom || (end == newFrom && newFrom > 0) {
				continue // (counted with the chunk before)
			}
			if end >= len(b) {
				s.edge = append(s.edge, match{kind, v}) // may go on in the next chunk
				continue
			}
			s.add(kind, v)
			got = append(got, match{kind, v})
		}
	}
	return got
}

func (s *Scanner) add(kind, v string) {
	if _, ok := s.found[v]; ok {
		return
	}
	if s.count[kind] >= maxPerKind {
		return
	}
	s.count[kind]++
	s.found[v] = kind
	s.order = append(s.order, v)
}

// Found lists what was found, by kind then value (the end of the last chunk
// fed counts as the end of what there is).
func (s *Scanner) Found() map[string]string {
	s.settle()
	out := make(map[string]string, len(s.found))
	for v, k := range s.found {
		out[v] = k
	}
	return out
}

// narrow reads the text at b[at:], one byte per character (wide: UTF-16LE,
// skipping the zero bytes), while ok says the character belongs, for at most
// max characters. It returns the text and where it ends in b.
func narrow(b []byte, at int, wide bool, max int, ok func(c byte) bool) (string, int) {
	var out []byte
	step := 1
	if wide {
		step = 2
	}
	i := at
	for ; i+step <= len(b) && len(out) < max; i += step {
		c := b[i]
		if wide && b[i+1] != 0 {
			break
		}
		if !ok(c) {
			break
		}
		out = append(out, c)
	}
	return string(out), i
}

func urlChar(c byte) bool {
	return c > 0x20 && c < 0x7f && c != '"' && c != '\'' && c != '<' && c != '>' && c != '\\' && c != '`' && c != '{' && c != '}' && c != '|' && c != '^'
}

// urlAt reads a web address starting at b[at:] ("http…").
func urlAt(b []byte, at int, wide bool) (kind, v string, end int) {
	raw, end, packed := narrowURL(b, at, wide)
	clipped := len(raw) > maxURL
	if clipped {
		// Longer than any address: only a webhook or a bot at its start is
		// taken (their tokens have a known shape and length), never a web
		// address.
		raw = raw[:maxURL]
	}
	raw = strings.TrimRight(raw, ".,;:)]")
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		return "", "", end
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || !plausibleHost(u.Hostname()) {
		return "", "", end
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case (host == "discord.com" || host == "discordapp.com" || host == "canary.discord.com" || host == "ptb.discord.com") && strings.HasPrefix(u.Path, "/api/webhooks/"):
		parts := strings.Split(strings.TrimPrefix(u.Path, "/api/webhooks/"), "/")
		if len(parts) >= 2 && allDigits(parts[0]) {
			// The token: its own characters only, and no more than a
			// webhook token is long. A program's strings often sit back to
			// back with nothing between them (Go's do): the next one would
			// otherwise run on into the token.
			tok := parts[1]
			for i := 0; i < len(tok); i++ {
				if c := tok[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
					tok = tok[:i]
					break
				}
			}
			if len(tok) > webhookTokenLen {
				tok = tok[:webhookTokenLen]
			}
			if len(tok) >= 20 {
				return KindDiscord, "https://" + host + "/api/webhooks/" + parts[0] + "/" + tok, end
			}
		}
		return "", "", end
	case host == "api.telegram.org" && strings.HasPrefix(u.Path, "/bot"):
		tok := strings.SplitN(strings.TrimPrefix(u.Path, "/bot"), "/", 2)[0]
		if botToken(tok) {
			return KindTelegram, tok, end
		}
		return "", "", end
	}
	if clipped || boilerplate(host) {
		return "", "", end
	}
	if packed {
		// Another string follows with nothing between: where this address
		// ends and that text begins can't be told, so only its site is kept.
		return KindURL, u.Scheme + "://" + u.Host + "/", end
	}
	return KindURL, raw, end
}

// narrowURL reads a web address at b[at:] (as narrow, with urlChar) for at
// most maxURL+1 characters, and stops where another "http" begins after the
// scheme: strings packed back to back with nothing between them (a Go
// program's are), the next one an address of its own. packed: it stopped
// there. Each address is read once and never past that bound, whatever the
// memory holds.
func narrowURL(b []byte, at int, wide bool) (raw string, end int, packed bool) {
	step := 1
	if wide {
		step = 2
	}
	var out []byte
	i := at
	for ; i+step <= len(b) && len(out) <= maxURL; i += step {
		c := b[i]
		if wide && b[i+1] != 0 {
			break
		}
		if !urlChar(c) {
			break
		}
		if len(out) >= 8 && c == 'h' && i+4*step <= len(b) && b[i+step] == 't' && b[i+2*step] == 't' && b[i+3*step] == 'p' &&
			(!wide || (b[i+step+1] == 0 && b[i+2*step+1] == 0 && b[i+3*step+1] == 0)) {
			return string(out), i, true
		}
		out = append(out, c)
	}
	return string(out), i, false
}

// tokenAt reads a Telegram bot token around b[at:] (":AA…"): the bot's number
// before it, its secret after.
func tokenAt(b []byte, at int, wide bool) (kind, v string, end int) {
	step := 1
	if wide {
		step = 2
	}
	i := at
	for n := 0; i-step >= 0 && n < 11; n++ {
		c := b[i-step]
		if wide && b[i-step+1] != 0 {
			break
		}
		if c < '0' || c > '9' {
			break
		}
		i -= step
	}
	digits, _ := narrow(b, i, wide, 11, func(c byte) bool { return c >= '0' && c <= '9' })
	secret, end := narrow(b, at+step, wide, 40, func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
	})
	tok := digits + ":" + secret
	if !botToken(tok) {
		return "", "", end
	}
	return KindTelegram, tok, end
}

// botToken: a Telegram bot token is the bot's number (8 to 10 digits), a
// colon and 35 characters starting with "AA".
func botToken(t string) bool {
	id, secret, ok := strings.Cut(t, ":")
	if !ok || len(id) < 8 || len(id) > 10 || !allDigits(id) || len(secret) != 35 || !strings.HasPrefix(secret, "AA") {
		return false
	}
	for i := 0; i < len(secret); i++ {
		c := secret[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// plausibleHost: a real host name or IP address, not a fragment of text.
func plausibleHost(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	if !strings.Contains(h, ".") || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	tld := labels[len(labels)-1]
	if len(tld) < 2 || allDigits(tld) {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// boilerplate hosts appear in nearly every program (XML namespaces,
// certificate checks, standards bodies): never where a stealer sends.
func boilerplate(host string) bool {
	for _, b := range []string{"www.w3.org", "w3.org", "schemas.microsoft.com", "schemas.xmlsoap.org", "schemas.openxmlformats.org",
		"www.apple.com", "ns.adobe.com", "purl.org", "xml.org", "www.xml.org", "ocsp.digicert.com", "crl3.digicert.com", "crl4.digicert.com",
		"www.digicert.com", "cacerts.digicert.com", "ocsp.apple.com", "crl.apple.com", "www.microsoft.com", "go.microsoft.com",
		"crl.microsoft.com", "ocsp.sectigo.com", "crl.sectigo.com", "ocsp.comodoca.com", "crl.comodoca.com", "ocsp.globalsign.com",
		"crl.globalsign.com", "secure.globalsign.com", "ocsp.usertrust.com", "crl.usertrust.com", "json-schema.org", "golang.org", "go.dev",
		// the names of picture metadata (a screenshot it took carries them)
		"ns.microsoft.com", "cipa.jp", "iptc.org", "www.iptc.org", "ns.useplus.org", "www.npes.org"} {
		if host == b {
			return true
		}
	}
	return false
}

// Addresses turns what was found in memory and in the program file into the
// list the alert keeps.
func Addresses(inMemory, inFile map[string]string) []alerts.Address {
	where := map[string]string{}
	kinds := map[string]string{}
	for v, k := range inMemory {
		where[v], kinds[v] = "memory", k
	}
	for v, k := range inFile {
		if where[v] == "memory" {
			where[v] = "memory+file"
		} else {
			where[v] = "file"
		}
		kinds[v] = k
	}
	var out []alerts.Address
	for v, w := range where {
		if w == "memory" && kinds[v] == KindURL && glued(v, kinds) {
			continue
		}
		if kinds[v] == KindDiscord && cutShort(v, kinds) {
			continue
		}
		out = append(out, alerts.Address{Kind: kinds[v], Value: v, Where: w})
	}
	// A webhook first (it can be shut down), the most complete one first.
	rank := map[string]int{KindDiscord: 0, KindTelegram: 1, KindURL: 2, KindConn: 3}
	sort.Slice(out, func(i, j int) bool {
		if rank[out[i].Kind] != rank[out[j].Kind] {
			return rank[out[i].Kind] < rank[out[j].Kind]
		}
		if out[i].Kind == KindDiscord && len(out[i].Value) != len(out[j].Value) {
			return len(out[i].Value) > len(out[j].Value) // a whole token before a short one
		}
		if (out[i].Where == "memory") != (out[j].Where == "memory") {
			return out[j].Where == "memory" // the attacker's for certain first
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// cutShort: webhook v is the start of another one found (its token cut where
// a piece of memory ended, or read short): not an address of its own.
func cutShort(v string, kinds map[string]string) bool {
	for u, k := range kinds {
		if k == KindDiscord && len(u) > len(v) && strings.HasPrefix(u, v) {
			return true
		}
	}
	return false
}

// glued: v is another address found with more text run on after it, not an
// address of its own. In memory, the fields of a record lie end to end (a
// saved login's site, then its user name, with nothing between), and the
// scan reads on into the next field: "https://site/login" then
// "https://site/loginemailname@mail.compassword…". Only a continuation that
// a web address can't have after that point counts as glued: a path, query
// or fragment going on ("/", "?", "#", "&", "=") doesn't.
func glued(v string, kinds map[string]string) bool {
	for u, k := range kinds {
		if k != KindURL || len(u) >= len(v) || !strings.HasPrefix(v, u) {
			continue
		}
		if !strings.ContainsRune("/?#&=;%", rune(v[len(u)])) && !strings.HasSuffix(u, "/") {
			return true
		}
	}
	return false
}

// Shareable says whether an address is certainly the attacker's, not
// something of yours the stealer was holding: a bot token or webhook, an
// address that's in its program file, a bare IP address, or a connection it
// had open.
func Shareable(kind, value, where string) bool {
	switch kind {
	case KindTelegram, KindDiscord, KindConn:
		return true
	case KindURL:
		if where == "file" || where == "memory+file" {
			return true
		}
		if u, err := url.Parse(value); err == nil && net.ParseIP(u.Hostname()) != nil {
			return true
		}
	}
	return false
}
