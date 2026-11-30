package autopsy

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

const tok = "7134567890:AAHk3n2Lq9xZr8Yv6Tt5Ww4Uu3Ss2Rr1Qq0"

func scanAll(chunks ...[]byte) map[string]string {
	s := NewScanner()
	for _, c := range chunks {
		s.Feed(c)
	}
	return s.Found()
}

func TestFindsBotTokensWebhooksAndURLs(t *testing.T) {
	mem := []byte("\x00\x01junk https://api.telegram.org/bot" + tok + "/sendDocument?chat_id=1 more " +
		"POST https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEF0123456789_- tail " +
		"gate=http://185.199.1.7:8080/upload.php\x00 and http://www.w3.org/2001/XMLSchema and http://notahost/x")
	got := scanAll(mem)
	want := map[string]string{
		tok: KindTelegram,
		"https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEF0123456789_-": KindDiscord,
		"http://185.199.1.7:8080/upload.php": KindURL,
	}
	for v, k := range want {
		if got[v] != k {
			t.Errorf("missing %s %s; got %v", k, v, got)
		}
	}
	for v := range got {
		if strings.Contains(v, "w3.org") || strings.Contains(v, "notahost") {
			t.Errorf("kept %s", v)
		}
	}
}

func TestBareTokenAndUTF16(t *testing.T) {
	wide := utf16le("token=" + tok + ";url=https://evil.example.net/p")
	got := scanAll(wide)
	if got[tok] != KindTelegram {
		t.Errorf("UTF-16 token not found: %v", got)
	}
	if got["https://evil.example.net/p"] != KindURL {
		t.Errorf("UTF-16 URL not found: %v", got)
	}
	if got := scanAll([]byte("x" + tok + "x")); got[tok] != "" {
		t.Errorf("a token run into other text was kept: %v", got)
	}
	if got := scanAll([]byte(" 12:AAxyz ")); len(got) != 0 {
		t.Errorf("not a token: %v", got)
	}
}

func TestMatchAcrossChunks(t *testing.T) {
	s := "....https://exfil.example.org/collect?id=42 ...."
	mid := strings.Index(s, "exfil")
	got := scanAll([]byte(s[:mid]), []byte(s[mid:]))
	if got["https://exfil.example.org/collect?id=42"] != KindURL {
		t.Errorf("split URL not found: %v", got)
	}
}

func TestShareable(t *testing.T) {
	cases := []struct {
		kind, v, where string
		want           bool
	}{
		{KindTelegram, tok, "memory", true},
		{KindURL, "https://mail.example.com/inbox", "memory", false}, // could be the person's own
		{KindURL, "https://panel.example.com/gate", "file", true},
		{KindURL, "http://185.199.1.7/upload", "memory", true},
		{KindConn, "185.199.1.7:443", "connection", true},
	}
	for _, c := range cases {
		if got := Shareable(c.kind, c.v, c.where); got != c.want {
			t.Errorf("Shareable(%s, %s, %s) = %v", c.kind, c.v, c.where, got)
		}
	}
}

func TestAddressesOrder(t *testing.T) {
	out := Addresses(map[string]string{"https://a.example.com/": KindURL, tok: KindTelegram}, map[string]string{"https://b.example.com/": KindURL, "https://a.example.com/": KindURL})
	if len(out) != 3 || out[0].Kind != KindTelegram || out[1].Where != "memory+file" || out[2].Where != "file" {
		t.Errorf("addresses = %+v", out)
	}
}

func BenchmarkScan(b *testing.B) {
	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = byte(i*7 + i/3)
	}
	b.SetBytes(int64(len(chunk)))
	for i := 0; i < b.N; i++ {
		s := NewScanner()
		s.Feed(chunk)
	}
}

// A Go program keeps its strings back to back: the next one mustn't run on
// into a webhook's token.
func TestWebhookTokenStopsWhereTheTokenDoes(t *testing.T) {
	tok := strings.Repeat("Ab3_-", 13) + "XYZ" // 68 characters, as Discord's are
	for in, want := range map[string]string{
		"https://discord.com/api/webhooks/1180000000000000001/" + tok + "https://api.telegram.org/bot1": tok,
		"https://discord.com/api/webhooks/1180000000000000001/" + tok + "cgocheck":                      tok,
		"https://discord.com/api/webhooks/1180000000000000001/short-but-twenty-chars:x":                 "short-but-twenty-chars",
	} {
		s := NewScanner()
		s.Feed([]byte(" " + in + " "))
		got := ""
		for v, kind := range s.Found() {
			if kind == KindDiscord {
				got = v
			}
		}
		if got != "https://discord.com/api/webhooks/1180000000000000001/"+want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// Many strings packed together, longer than any address: the webhook and
// the bot at their start are still found.
func TestAddressesInALongRunOfPackedStrings(t *testing.T) {
	tok := strings.Repeat("Ab3_-", 13) + "XYZ"
	run := "https://discord.com/api/webhooks/1180000000000000001/" + tok +
		"https://discord.com/api/webhooks/1180000000000000002/" + strings.Repeat("Zz9", 22) + "xx" +
		"https://api.telegram.org/bot7012345678:AAHdQwErTyUiOpAsDfGhJkLzXcVbNm12345/sendDocument" +
		"https://discord.com/api/webhooks/1180000000000000003/" + strings.Repeat("Qq7", 22) + "yy" +
		strings.Repeat("0001020304050607080910", 40)
	s := NewScanner()
	s.Feed([]byte("\x00" + run + "\x00"))
	got := s.Found()
	for _, want := range []string{"https://discord.com/api/webhooks/1180000000000000001/" + tok, "7012345678:AAHdQwErTyUiOpAsDfGhJkLzXcVbNm12345"} {
		if got[want] == "" {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	n := 0
	for _, k := range got {
		if k == KindDiscord {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d webhooks: %v", n, got)
	}
	for v, k := range got {
		if k == KindURL && len(v) > 120 {
			t.Errorf("a run of strings kept as a web address: %q", v)
		}
	}
}

// A webhook split between two pieces of memory: the whole one, never the
// start of it on its own (that would be shut down in vain).
func TestWebhookSplitAcrossChunks(t *testing.T) {
	tok := strings.Repeat("Ab3_-", 13) + "XYZ"
	hook := "https://discord.com/api/webhooks/1180000000000000001/" + tok
	for cut := 40; cut < len(hook); cut += 7 {
		s := NewScanner()
		s.Feed([]byte(strings.Repeat("x", 3000) + " " + hook[:cut]))
		s.Feed([]byte(hook[cut:] + " " + strings.Repeat("y", 3000)))
		got := s.Found()
		n := 0
		for v, k := range got {
			if k == KindDiscord {
				n++
				if v != hook {
					t.Errorf("cut at %d: %q", cut, v)
				}
			}
		}
		if n != 1 {
			t.Errorf("cut at %d: %d webhooks: %v", cut, n, got)
		}
	}
	// At the very end of what there is: still found.
	s := NewScanner()
	s.Feed([]byte("zz " + hook))
	if s.Found()[hook] != KindDiscord {
		t.Error("a webhook at the end of the last chunk was lost")
	}
	// And with a Break after it.
	s = NewScanner()
	s.Feed([]byte("zz " + hook))
	s.Break()
	s.Feed([]byte("other region"))
	if s.Found()[hook] != KindDiscord {
		t.Error("a webhook at the end of a region was lost")
	}
}

// A short copy of a webhook (read short somewhere else) is dropped, and the
// whole one comes first, ahead of a bot.
func TestAddressesDropShortCopiesAndPutTheWholeWebhookFirst(t *testing.T) {
	tok := strings.Repeat("Ab3_-", 13) + "XYZ"
	whole := "https://discord.com/api/webhooks/1180000000000000001/" + tok
	short := whole[:len(whole)-30]
	other := "https://discord.com/api/webhooks/1180000000000000002/" + strings.Repeat("Q", 25)
	got := Addresses(map[string]string{short: KindDiscord, whole: KindDiscord, other: KindDiscord, "7012345678:AAHdQwErTyUiOpAsDfGhJkLzXcVbNm12345": KindTelegram}, nil)
	if len(got) != 3 || got[0].Value != whole || got[1].Value != other || got[2].Kind != KindTelegram {
		t.Fatalf("%+v", got)
	}
}

// Another address straight after a web address, nothing between: only the
// site of the first is kept, not text that may belong to the next string.
func TestPackedWebAddressKeepsOnlyItsSite(t *testing.T) {
	s := NewScanner()
	s.Feed([]byte(" https://panel.evil.example/gate.phpNextStringhttps://second.example/x "))
	got := s.Found()
	if got["https://panel.evil.example/"] != KindURL || got["https://second.example/x"] != KindURL {
		t.Fatalf("%v", got)
	}
	for v := range got {
		if strings.Contains(v, "NextString") {
			t.Fatalf("glued text kept: %q", v)
		}
	}
}

// Memory full of "http" (or of tiny addresses) costs about what ordinary
// memory does: every address is read once, never past its bound.
func TestHostileMemoryIsCheap(t *testing.T) {
	plain := bytes.Repeat([]byte("abcdefghijklmnop"), 512<<10) // 8 MB
	inputs := map[string][]byte{
		"http":  bytes.Repeat([]byte("http"), 2<<20),
		"tiny":  bytes.Repeat([]byte("https://a.b/"), 8<<20/12),
		"long":  bytes.Repeat([]byte("https://a.bc/"+strings.Repeat("z", 280)), 8<<20/293),
		"wide":  bytes.Repeat(utf16le("http"), 1<<20),
		"token": bytes.Repeat([]byte("1234567890:AA"), 8<<20/13),
	}
	scan := func(b []byte) time.Duration {
		t0 := time.Now()
		s := NewScanner()
		for i := 0; i < len(b); i += 1 << 20 {
			s.Feed(b[i:min(len(b), i+1<<20)])
		}
		s.Found()
		return time.Since(t0)
	}
	base := scan(plain)
	for name, b := range inputs {
		if d := scan(b); d > 3*time.Second {
			t.Errorf("%s: 8 MB took %v (plain memory: %v)", name, d, base)
		}
	}
}

func BenchmarkScanHostile(b *testing.B) {
	in := bytes.Repeat([]byte("https://a.b/"), 8<<20/12)
	b.SetBytes(int64(len(in)))
	for i := 0; i < b.N; i++ {
		s := NewScanner()
		for j := 0; j < len(in); j += 1 << 20 {
			s.Feed(in[j:min(len(in), j+1<<20)])
		}
		s.Found()
	}
}
