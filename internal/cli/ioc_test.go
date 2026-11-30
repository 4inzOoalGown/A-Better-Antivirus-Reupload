package cli

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/takedown"
)

// (Test data may spell a webhook's address out: tests never ship.)
const testHook = "https://discord.com/api/webhooks/1180000000000000000/EXAMPLE-not-a-real-webhook-token"

func caughtWithAddresses() *alerts.Alert {
	return &alerts.Alert{ID: "20261127-140207-7f3a", Process: &alerts.Process{Image: `C:\x.exe`, SHA256: "ab12"}, Autopsy: &alerts.Autopsy{
		Addresses: []alerts.Address{
			{Kind: "url", Value: "http://ip-api.com/json", Where: "memory"},
			{Kind: "discord-webhook", Value: testHook, Where: "memory"},
			{Kind: "telegram-bot", Value: "7012345678:AAH" + strings.Repeat("x", 32), Where: "file"},
		}}}
}

// fakeDiscord answers every DELETE with status (and counts them).
func fakeDiscord(t *testing.T, status int, body string) *int {
	t.Helper()
	n := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		if r.Method != http.MethodDelete || !strings.HasSuffix(r.URL.Path, "/EXAMPLE-not-a-real-webhook-token") {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	was := takedownClient
	takedownClient = &takedown.Client{HTTP: srv.Client(), Base: srv.URL + "/api/v10/webhooks/"}
	t.Cleanup(func() { takedownClient = was })
	return &n
}

// save applies a change to a (as alerts.Update does to the file).
func saveTo(a *alerts.Alert) func(func(*alerts.Alert)) error {
	return func(fn func(*alerts.Alert)) error { fn(a); return nil }
}

func TestWebhookDeleteKeepsWhatHappenedInTheAlert(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		state  string
	}{
		{204, "", alerts.TakedownDeleted},
		{404, `{"code": 10015}`, alerts.TakedownGone},
		{429, `{"retry_after": 12.5}`, alerts.TakedownLimited},
		{503, "", alerts.TakedownFailed},
	} {
		calls := fakeDiscord(t, c.status, c.body)
		a := caughtWithAddresses()
		n, tk, err := deleteWebhook(context.Background(), a, "2", false, saveTo(a))
		if err != nil || n != 2 || tk.State != c.state || *calls != 1 {
			t.Fatalf("%d: %d %+v %v (%d calls)", c.status, n, tk, err, *calls)
		}
		kept := a.TakedownOf(testHook)
		if kept == nil || kept.State != c.state || kept.Words == "" || kept.Time.IsZero() {
			t.Fatalf("%d: not kept: %+v", c.status, a.Takedowns)
		}
		if c.state == alerts.TakedownLimited && kept.RetryAt.Sub(kept.Time) != 12500*time.Millisecond {
			t.Fatalf("retry at %v", kept.RetryAt)
		}
	}
}

func TestWebhookDeleteAsksDiscordOnlyWhenItMakesSense(t *testing.T) {
	calls := fakeDiscord(t, 204, "")
	a := caughtWithAddresses()
	// Not a webhook: refused, nothing asked.
	for _, arg := range []string{"1", "3", "0", "4", "x", "-1", "99999"} {
		if _, _, err := deleteWebhook(context.Background(), a, arg, false, saveTo(a)); err == nil {
			t.Errorf("address %s: deleted", arg)
		}
	}
	if _, _, err := deleteWebhook(context.Background(), a, "3", false, saveTo(a)); err == nil || !strings.Contains(err.Error(), "bot-report") {
		t.Errorf("a bot: %v", err)
	}
	// The computer is cut off: nothing tried, nothing kept.
	if _, _, err := deleteWebhook(context.Background(), a, "2", true, saveTo(a)); err == nil || !strings.Contains(err.Error(), "offline") || len(a.Takedowns) != 0 {
		t.Fatalf("isolated: %v %+v", err, a.Takedowns)
	}
	if *calls != 0 {
		t.Fatalf("%d calls", *calls)
	}
	// Deleted once: again is no new request.
	if _, tk, err := deleteWebhook(context.Background(), a, "2", false, saveTo(a)); err != nil || !tk.Done() || *calls != 1 {
		t.Fatal(err)
	}
	if _, tk, err := deleteWebhook(context.Background(), a, "2", false, saveTo(a)); err != nil || !tk.Done() || *calls != 1 {
		t.Fatalf("asked again: %v %d", err, *calls)
	}
	// Discord asked to wait: not before then.
	b := caughtWithAddresses()
	b.SetTakedown(alerts.Takedown{Kind: "discord-webhook", Value: testHook, State: alerts.TakedownLimited, Time: timeNow(), RetryAt: timeNow().Add(time.Minute)})
	if _, _, err := deleteWebhook(context.Background(), b, "2", false, saveTo(b)); err == nil || !strings.Contains(err.Error(), "wait") || *calls != 1 {
		t.Fatalf("asked before the wait was over: %v", err)
	}
	// It couldn't be noted: said.
	c := caughtWithAddresses()
	if _, _, err := deleteWebhook(context.Background(), c, "2", false, func(func(*alerts.Alert)) error { return errors.New("disk full") }); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("save error: %v", err)
	}
	// No autopsy: nothing to delete.
	if _, _, err := deleteWebhook(context.Background(), &alerts.Alert{ID: "x"}, "1", false, saveTo(a)); err == nil {
		t.Fatal("no addresses")
	}
}

func TestIocCommandsAreThere(t *testing.T) {
	root := newRoot()
	for _, args := range [][]string{{"ioc", "list"}, {"ioc", "webhook-delete"}, {"ioc", "bot-report"}, {"alerts", "done"}, {"bait", "replant"}, {"phone", "weekly"}} {
		c, _, err := root.Find(args)
		if err != nil || c.Name() != args[1] || c.Hidden {
			t.Errorf("no `aba %s`: %v", strings.Join(args, " "), err)
		}
	}
}

func TestStepOf(t *testing.T) {
	a := caughtWithAddresses()
	a.Autopsy.Finished, a.Autopsy.Steps = time.Now(), []string{"Kill x.exe.", "Change your passwords."}
	if k, txt, steps, err := stepOf(a, "2"); err != nil || txt != "Change your passwords." || k != alerts.StepKey(txt) || len(steps) != 2 {
		t.Fatalf("%q %q %v", k, txt, err)
	}
	if _, txt, _, err := stepOf(a, alerts.StepKey("Kill x.exe.")); err != nil || txt != "Kill x.exe." {
		t.Fatalf("by ID: %q %v", txt, err)
	}
	for _, bad := range []string{"0", "3", "", "abcdefabcdef", "01234567890123"} {
		if _, _, _, err := stepOf(a, bad); err == nil {
			t.Errorf("%q: found", bad)
		}
	}
	if _, _, _, err := stepOf(&alerts.Alert{ID: "x", Test: true}, "1"); err == nil {
		t.Error("a test has no steps")
	}
}
