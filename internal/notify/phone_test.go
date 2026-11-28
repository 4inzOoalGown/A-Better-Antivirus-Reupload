package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
)

func TestNtfyAndDiscord(t *testing.T) {
	var got []*http.Request
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got, bodies = append(got, r), append(bodies, string(b))
	}))
	defer srv.Close()

	a := &alerts.Alert{ID: "x", Title: "Bait read by evil.exe", Tier: config.TierCritical,
		Baits:   []alerts.BaitHit{{Name: "passwords.txt on the Desktop", Access: "read"}},
		Process: &alerts.Process{PID: 42, Image: `C:\Users\b\AppData\Local\Temp\evil.exe`}}
	a.AddAction(config.ActionFreeze, nil, "")
	m := FromAlert(a)

	s := NewSender(config.PhoneConfig{Kind: "ntfy", Ntfy: config.NtfyConfig{Server: srv.URL, Topic: "my-topic", Token: "tk"}}, nil)
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	r := got[0]
	if r.URL.Path != "/my-topic" || r.Header.Get("Priority") != "5" || r.Header.Get("Authorization") != "Bearer tk" ||
		!strings.Contains(bodies[0], "evil.exe") || !strings.Contains(bodies[0], "✓ freeze") {
		t.Fatalf("ntfy request wrong: %v %v %q", r.URL, r.Header, bodies[0])
	}

	s = NewSender(config.PhoneConfig{Kind: "discord", Discord: config.DiscordConfig{WebhookURL: srv.URL + "/api/webhooks/1/abc"}}, nil)
	if err := s.Send(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	json.Unmarshal([]byte(bodies[1]), &payload)
	if emb := payload["embeds"].([]any)[0].(map[string]any); emb["title"] != m.Title {
		t.Fatalf("discord payload: %s", bodies[1])
	}
}

func TestDialCacheFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	// An unresolvable name that's in the cache must still connect.
	c := NewDialCache(map[string][]string{"aba-cached.invalid": {"127.0.0.1"}})
	conn, err := c.DialContext(context.Background(), "tcp", "aba-cached.invalid:"+port)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestFromAlertNamesTheMachineAndTheDownload(t *testing.T) {
	old := machineName
	defer func() { machineName = old }()
	machineName = func() string { return cleanName("MOMS-LAPTOP\r\nBcc: x") }

	img := "/tmp/x7f3/evil"
	a := &alerts.Alert{ID: "x", Title: "Bait read by evil", Tier: config.TierCritical,
		Process: &alerts.Process{PID: 42, Image: img, Origin: &origin.Origin{File: img, URL: "https://cdn.example/evil.zip"}}}
	m := FromAlert(a)
	if m.Title != "Bait read by evil (MOMS-LAPTOPBccx)" {
		t.Fatalf("title: %q", m.Title)
	}
	if !strings.Contains(m.Body, "Downloaded from: https://cdn.example/evil.zip\n") {
		t.Fatalf("body: %q", m.Body)
	}
	// Marked on what started it, not on the program: say which file.
	a.Process.Origin.File = "/home/b/Downloads/setup"
	if m := FromAlert(a); !strings.Contains(m.Body, "Downloaded from: https://cdn.example/evil.zip (setup)\n") {
		t.Fatalf("body: %q", m.Body)
	}
	machineName = func() string { return "" }
	if m := FromAlert(a); m.Title != a.Title {
		t.Fatalf("no name: %q", m.Title)
	}
}

// A send that fails says why, never the channel's secrets: the app shows the
// error (phone set's testError, phone test's message) on its page.
func TestFailedSendHidesSecrets(t *testing.T) {
	const topic, token = "aba-secret-topic-7f3k", "tk_9s8d7f6g5h4j3k2l"
	const hookID, hookToken = "123456789012345678", "AbCdEf-GhIjKlMnOpQrStUvWxYz_0123456789abcdefghijklmnopqrstuvwxyzAB"
	// A server that echoes the request back in its error, and one that isn't there.
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no such thing: "+r.URL.String()+" "+r.Header.Get("Authorization"), http.StatusNotFound)
	}))
	defer echo.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	m := Message{Title: "test", Body: "test"}
	for _, base := range []string{echo.URL, deadURL} {
		for _, p := range []config.PhoneConfig{
			{Kind: "ntfy", Ntfy: config.NtfyConfig{Server: base, Topic: topic, Token: token}},
			{Kind: "discord", Discord: config.DiscordConfig{WebhookURL: base + "/api/webhooks/" + hookID + "/" + hookToken}},
		} {
			err := NewSender(p, nil).Send(context.Background(), m)
			if err == nil {
				t.Fatalf("%s via %s: no error", p.Kind, base)
			}
			for _, sec := range []string{topic, token, hookID, hookToken} {
				if strings.Contains(err.Error(), sec) {
					t.Errorf("%s via %s: the error shows a secret: %v", p.Kind, base, err)
				}
			}
			if !strings.Contains(err.Error(), "127.0.0.1") {
				t.Errorf("%s via %s: the error should still say where: %v", p.Kind, base, err)
			}
		}
	}
	// A webhook URL that doesn't even parse (Go's error quotes it).
	err := NewSender(config.PhoneConfig{Kind: "discord", Discord: config.DiscordConfig{WebhookURL: "https://discord.com/api/webhooks/" + hookID + "/" + hookToken + "\x7f"}}, nil).Send(context.Background(), m)
	if err == nil || strings.Contains(err.Error(), hookToken) {
		t.Errorf("unparsable webhook: %v", err)
	}
	// Pushover and email: their keys and password.
	s := NewSender(config.PhoneConfig{Kind: "pushover", Pushover: config.PushoverConfig{AppToken: "a" + token, UserKey: "u" + token}}, nil)
	if e := s.hidden(errors.New("bad token a" + token + " for user u" + token)); strings.Contains(e.Error(), token) {
		t.Errorf("pushover: %v", e)
	}
	s = NewSender(config.PhoneConfig{Kind: "email", Email: config.EmailConfig{Host: "127.0.0.1", Port: 1, Password: "hunter2-hunter2"}}, nil)
	if e := s.hidden(errors.New("535 bad password hunter2-hunter2")); strings.Contains(e.Error(), "hunter2") {
		t.Errorf("email: %v", e)
	}
}
