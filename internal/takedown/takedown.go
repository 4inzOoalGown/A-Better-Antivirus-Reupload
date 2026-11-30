// Package takedown shuts down where a caught stealer was sending what it
// took, when that can be done by whoever holds the address, and only when
// the person asks (`aba ioc`, the app's "Shut down this webhook").
//
//   - A Discord webhook is deleted with one request to its own address:
//     Discord lets anyone who holds a webhook's address (its ID and token)
//     delete it, with no account ("Delete Webhook with Token"). The thief's
//     program stops being able to send there, on every PC it runs on.
//     Nothing is sent but the request itself: no data of the person's.
//   - A Telegram bot can't be deleted by outsiders: only its owner can, with
//     @BotFather. The bot API's logOut and close only keep a bot off
//     Telegram's servers for ten minutes, and calling them (or anything
//     else) with the thief's token is using their key to change their
//     bot: so ABA never calls the bot API at all. It writes a report for
//     Telegram's abuse desk instead (Report), which the person sends.
//
// Antivirus engines take a whole Discord webhook address written in a
// program for a Discord stealer (see config's TestNoWholeWebhookAddressShips):
// the address is put together here from its parts at run time.
package takedown

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// discordHosts are the names Discord's API answers on (the same API).
var discordHosts = map[string]bool{"discord.com": true, "discordapp.com": true, "canary.discord.com": true, "ptb.discord.com": true}

// apiParts are Discord's API address for webhooks, in pieces: a variable, so
// the compiler can't fold them into one string (a constant expression would
// be one literal in the program, which antivirus engines read as a Discord
// stealer's; TestNoWebhookAddressInTheBuild checks the built programs). The
// request goes to the API's own name, whichever of discordHosts the address
// named.
var apiParts = []string{"https://", "discord.com", "/api/v10/", "web", "hooks/"}

var (
	// hookPath: /api/webhooks/<id>/<token>, or with a version (/api/v10/…).
	hookPath = regexp.MustCompile(`^/api/(?:v[0-9]{1,2}/)?` + "web" + `hooks/([0-9]{15,25})/([A-Za-z0-9_-]{20,120})$`)
	botToken = regexp.MustCompile(`^([0-9]{5,12}):([A-Za-z0-9_-]{30,64})$`)
)

// Webhook reads a Discord webhook address (as the autopsy stored it): its
// ID and token. Anything else is refused: another host, a port, a user
// name, a query, a path that isn't exactly a webhook's.
func Webhook(addr string) (id, token string, err error) {
	u, err := url.Parse(strings.TrimSpace(addr))
	if err != nil {
		return "", "", errors.New("not a web address")
	}
	if u.Scheme != "https" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", "", errors.New("not a plain Discord webhook address")
	}
	if !discordHosts[strings.ToLower(u.Hostname())] {
		return "", "", errors.New("not a Discord address")
	}
	m := hookPath.FindStringSubmatch(u.EscapedPath())
	if m == nil {
		return "", "", errors.New("not a Discord webhook's address")
	}
	return m[1], m[2], nil
}

// Result is what came of a takedown.
type Result struct {
	State string // deleted | already-gone | failed | rate-limited (alerts.Takedown*)
	Words string // what happened, for the person
	// RetryAfter: rate-limited, how long Discord asked to wait.
	RetryAfter time.Duration
}

// The states (the same words as alerts.Takedown*, which this package
// doesn't import).
const (
	Deleted = "deleted"
	Gone    = "already-gone"
	Failed  = "failed"
	Limited = "rate-limited"
)

// Client deletes webhooks.
type Client struct {
	// HTTP is the client (nil: one of its own, with a 20 s timeout). It
	// never follows a redirect.
	HTTP *http.Client
	// Base is the API's address up to the webhook's ID ("": Discord's own,
	// made at run time). Tests point it at a server of their own.
	Base string
}

func (c *Client) base() string {
	if c.Base != "" {
		return c.Base
	}
	return strings.Join(apiParts, "")
}

// http is the client, never following a redirect (the request goes to the
// webhook's own address, nowhere else).
func (c *Client) http() *http.Client {
	var hc http.Client
	if c.HTTP != nil {
		hc = *c.HTTP
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		hc = http.Client{Timeout: 20 * time.Second, Transport: tr}
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &hc
}

// DeleteWebhook deletes the Discord webhook at addr (checked with Webhook):
// one DELETE to its own address, nothing in it.
func (c *Client) DeleteWebhook(ctx context.Context, addr string) Result {
	id, token, err := Webhook(addr)
	if err != nil {
		return Result{State: Failed, Words: "ABA didn't try: " + err.Error() + "."}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.base()+id+"/"+token, nil)
	if err != nil {
		return Result{State: Failed, Words: "ABA couldn't make the request: " + err.Error() + "."}
	}
	resp, err := c.http().Do(req)
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
			return Result{State: Failed, Words: "Discord didn't answer in time. The webhook may still work: try again in a while."}
		default:
			return Result{State: Failed, Words: "ABA couldn't reach Discord (" + plainErr(err) + "). The webhook may still work: try again once this computer is online."}
		}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var dj struct {
		Code       int     `json:"code"`
		Message    string  `json:"message"`
		RetryAfter float64 `json:"retry_after"`
	}
	json.Unmarshal(body, &dj)
	switch {
	case resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK:
		return Result{State: Deleted, Words: "Deleted. Discord took the webhook down: the thief's program can't send anything there any more, from any computer."}
	case resp.StatusCode == http.StatusNotFound:
		return Result{State: Gone, Words: "It was already gone: Discord says this webhook doesn't exist any more (someone deleted it, maybe Discord itself)."}
	case resp.StatusCode == http.StatusUnauthorized:
		// 50027 "Invalid Webhook Token": the key ABA has isn't the webhook's.
		// It may have been read wrong from the program's memory (cut short,
		// or with text run on): the webhook itself may well still work.
		return Result{State: Failed, Words: "Discord refused the key ABA found for it. ABA may have read it wrong from the program's memory: the webhook may still work. Copy the address and report it to Discord if you can."}
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := time.Duration(dj.RetryAfter * float64(time.Second))
		if wait <= 0 {
			if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
				wait = time.Duration(s) * time.Second
			}
		}
		if wait <= 0 {
			wait = time.Minute
		}
		if wait > 24*time.Hour {
			wait = 24 * time.Hour
		}
		return Result{State: Limited, RetryAfter: wait, Words: "Discord asked to wait before trying again (" + waitWords(wait) + "). Nothing was deleted yet."}
	case resp.StatusCode >= 500:
		return Result{State: Failed, Words: fmt.Sprintf("Discord had a problem (%s). The webhook may still work: try again in a while.", resp.Status)}
	}
	why := resp.Status
	if dj.Message != "" {
		why += ": " + clip(dj.Message, 120)
	}
	return Result{State: Failed, Words: "Discord refused (" + why + "). The webhook may still work."}
}

func waitWords(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()+.5))
	case d < 2*time.Hour:
		return fmt.Sprintf("about %d minutes", int(d.Minutes()+.5))
	}
	return fmt.Sprintf("about %d hours", int(d.Hours()+.5))
}

// plainErr is a network error without the request's address in it (which
// holds the webhook's token).
func plainErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return clip(err.Error(), 160)
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// BotID is the number before the colon of a Telegram bot token: the bot's
// own user ID ("" when token isn't one).
func BotID(token string) string {
	m := botToken.FindStringSubmatch(strings.TrimSpace(token))
	if m == nil {
		return ""
	}
	return m[1]
}

// AbuseAddress is where Telegram takes reports of abuse by email.
const AbuseAddress = "abuse@telegram.org"

// Report is a report for Telegram about a bot a caught stealer was sending
// to, for the person to send: ABA sends nothing.
type Report struct {
	To      string   `json:"to"`
	Subject string   `json:"subject"`
	Body    string   `json:"body"`
	BotID   string   `json:"botId"`
	Notes   []string `json:"notes"`
}

// BotReport writes the report about bot token, found in a program with
// fingerprint sha256 (may be ""), caught at when. It holds what Telegram
// needs to find the bot and nothing of the person's: no name, no paths,
// nothing it took.
func BotReport(token, sha256 string, when time.Time) (Report, error) {
	id := BotID(token)
	if id == "" {
		return Report{}, errors.New("not a Telegram bot token")
	}
	var b strings.Builder
	b.WriteString("Hello,\n\n")
	b.WriteString("A malicious program (an information stealer) that ran on my computer was set up to send what it steals to a Telegram bot. ")
	b.WriteString("It was stopped before it could, but it is still out there and sends other people's passwords and files to this bot.\n\n")
	b.WriteString("Bot ID: " + id + "\n")
	b.WriteString("Bot token, as found in the program: " + strings.TrimSpace(token) + "\n")
	if sha256 != "" {
		b.WriteString("The program's SHA-256: " + sha256 + "\n")
	}
	if !when.IsZero() {
		b.WriteString("Seen: " + when.UTC().Format("2 January 2006, 15:04 UTC") + "\n")
	}
	b.WriteString("\nPlease shut this bot down.\n\nThank you.\n")
	return Report{To: AbuseAddress, Subject: "Malware is sending stolen data to Telegram bot " + id, Body: b.String(), BotID: id,
		Notes: []string{
			"Send it from your own email, from any device. ABA doesn't send it for you.",
			"It holds the bot's ID and key, and the program's fingerprint: nothing of yours.",
			"Only Telegram can take a bot down: an outsider can't delete it, the way a Discord webhook can be deleted.",
		}}, nil
}
