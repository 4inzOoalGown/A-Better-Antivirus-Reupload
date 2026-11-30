package takedown

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// (Test data may spell a webhook's address out: tests never ship.)
const (
	hookID    = "1180000000000000000"
	hookToken = "EXAMPLE-not-real_0123456789abcdefghijklmnop"
	hookAddr  = "https://discord.com/api/webhooks/" + hookID + "/" + hookToken
)

func TestWebhookParsesOnlyWebhooks(t *testing.T) {
	id, tok, err := Webhook(hookAddr)
	if err != nil || id != hookID || tok != hookToken {
		t.Fatalf("%q %q %v", id, tok, err)
	}
	for _, ok := range []string{
		"https://canary.discord.com/api/webhooks/" + hookID + "/" + hookToken,
		"https://discordapp.com/api/v10/webhooks/" + hookID + "/" + hookToken,
	} {
		if _, _, err := Webhook(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"", "discord.com/api/webhooks/" + hookID + "/" + hookToken,
		"http://discord.com/api/webhooks/" + hookID + "/" + hookToken,
		"https://evil.example/api/webhooks/" + hookID + "/" + hookToken,
		"https://discord.com.evil.example/api/webhooks/" + hookID + "/" + hookToken,
		"https://discord.com:8443/api/webhooks/" + hookID + "/" + hookToken,
		"https://user@discord.com/api/webhooks/" + hookID + "/" + hookToken,
		hookAddr + "?wait=true", hookAddr + "#x", hookAddr + "/slack", hookAddr + "/../../x",
		"https://discord.com/api/webhooks/abc/" + hookToken,
		"https://discord.com/api/webhooks/" + hookID + "/short",
		"https://discord.com/api/webhooks/" + hookID + "/" + hookToken + "%2f..",
		"https://discord.com/api/users/" + hookID + "/" + hookToken,
	} {
		if _, _, err := Webhook(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// fake is a stand-in for Discord's API: it answers every request with
// answer, and checks each is exactly a DELETE of the webhook, with nothing in it.
func fake(t *testing.T, answer func(w http.ResponseWriter)) (*Client, *atomic.Int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodDelete || r.URL.Path != "/api/v10/webhooks/"+hookID+"/"+hookToken || r.URL.RawQuery != "" || len(body) != 0 {
			t.Errorf("request: %s %s %q", r.Method, r.URL, body)
		}
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("sent credentials: %v", r.Header)
		}
		answer(w)
	}))
	t.Cleanup(srv.Close)
	return &Client{HTTP: srv.Client(), Base: srv.URL + "/api/v10/webhooks/"}, &n
}

func TestDeleteWebhookStates(t *testing.T) {
	cases := []struct {
		name   string
		answer func(w http.ResponseWriter)
		state  string
		words  string
	}{
		{"deleted", func(w http.ResponseWriter) { w.WriteHeader(204) }, Deleted, "Deleted"},
		{"gone", func(w http.ResponseWriter) {
			w.WriteHeader(404)
			io.WriteString(w, `{"message": "Unknown Webhook", "code": 10015}`)
		}, Gone, "already gone"},
		{"bad token", func(w http.ResponseWriter) {
			w.WriteHeader(401)
			io.WriteString(w, `{"message": "Invalid Webhook Token", "code": 50027}`)
		}, Failed, "may still work"},
		{"rate limited", func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(429)
			io.WriteString(w, `{"message": "You are being rate limited.", "retry_after": 2.5, "global": false}`)
		}, Limited, "3 seconds"},
		{"server error", func(w http.ResponseWriter) { w.WriteHeader(502) }, Failed, "Discord had a problem"},
		{"refused", func(w http.ResponseWriter) {
			w.WriteHeader(403)
			io.WriteString(w, `{"message": "Missing\nAccess", "code": 50001}`)
		}, Failed, "Missing Access"},
		{"redirect not followed", func(w http.ResponseWriter) {
			w.Header().Set("Location", "https://elsewhere.example/")
			w.WriteHeader(302)
		}, Failed, "refused"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cl, n := fake(t, c.answer)
			r := cl.DeleteWebhook(context.Background(), hookAddr)
			if r.State != c.state || !strings.Contains(r.Words, c.words) || n.Load() != 1 {
				t.Fatalf("%+v (%d requests)", r, n.Load())
			}
			if strings.Contains(r.Words, hookToken) || strings.Contains(r.Words, "\n") {
				t.Fatalf("words: %q", r.Words)
			}
			if c.state == Limited && r.RetryAfter != 2500*time.Millisecond {
				t.Fatalf("retry after %v", r.RetryAfter)
			}
		})
	}
}

func TestDeleteWebhookTimeoutAndUnreachable(t *testing.T) {
	block := make(chan struct{})
	cl, _ := fake(t, func(w http.ResponseWriter) { <-block })
	defer close(block)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if r := cl.DeleteWebhook(ctx, hookAddr); r.State != Failed || !strings.Contains(r.Words, "in time") {
		t.Fatalf("%+v", r)
	}
	// Nobody listening: failed, and the words don't hold the token (Go's
	// errors name the address they were sending to).
	dead := &Client{Base: "https://127.0.0.1:1/api/v10/webhooks/", HTTP: &http.Client{Timeout: 2 * time.Second}}
	if r := dead.DeleteWebhook(context.Background(), hookAddr); r.State != Failed || strings.Contains(r.Words, hookToken) {
		t.Fatalf("%+v", r)
	}
}

func TestDeleteWebhookRefusesWhatIsntOne(t *testing.T) {
	cl, n := fake(t, func(w http.ResponseWriter) { w.WriteHeader(204) })
	if r := cl.DeleteWebhook(context.Background(), "https://evil.example/api/webhooks/"+hookID+"/"+hookToken); r.State != Failed || n.Load() != 0 {
		t.Fatalf("%+v, %d requests", r, n.Load())
	}
}

// The real client's address is Discord's own API, put together at run time.
func TestRealBase(t *testing.T) {
	if b := (&Client{}).base(); b != "https://discord.com/api/v10/webhooks/" {
		t.Fatal(b)
	}
}

func TestBotReport(t *testing.T) {
	tok := "7012345678:AAH" + strings.Repeat("x", 32)
	r, err := BotReport(tok, "ab12", time.Date(2026, 11, 30, 14, 2, 0, 0, time.UTC))
	if err != nil || r.To != AbuseAddress || r.BotID != "7012345678" || !strings.Contains(r.Body, tok) || !strings.Contains(r.Body, "ab12") ||
		!strings.Contains(r.Subject, "7012345678") || !strings.Contains(r.Body, "30 November 2026") || len(r.Notes) == 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for _, bad := range []string{"", "nope", "123:short", "abc:" + strings.Repeat("x", 35)} {
		if _, err := BotReport(bad, "", time.Time{}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
