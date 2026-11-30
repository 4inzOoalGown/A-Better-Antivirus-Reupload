//go:build linux || darwin

// Package apphelp is how the desktop app reaches ABA on macOS and Linux
// (docs/app-unix.md). The app's window runs as the person at the screen,
// with their ordinary rights; everything that needs root (ABA's data, every
// action) it asks of the service, over a local socket. The service checks
// who is on the other end (the kernel says: uid and pid), and gives the full
// view only to an app process holding a grant: a ticket only root can mint,
// for an administrator at the screen when ABA caught something, or after an
// administrator's password (`aba app grant`). Each request is then checked
// the way the Windows app's bridge checks the page's (package appapi).
//
// One connection per request: the request is one line of JSON; the answer
// is JSON until the connection closes. An action's answer also carries the
// read end of the CLI's output (SCM_RIGHTS), so the app reads its progress
// and result itself, even when the action stops or removes the service.
package apphelp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"

	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// The requests.
const (
	OpInfo        = "info"     // what this connection may see (+ the tour, with a grant)
	OpMint        = "mint"     // root only: a ticket for UID
	OpLocked      = "locked"   // the locked view (anyone)
	OpSnapshot    = "snapshot" // the read models (a grant)
	OpAlert       = "alert"
	OpHistory     = "history"
	OpBaits       = "baits"
	OpSettings    = "settings"
	OpCatalog     = "catalog"
	OpTrusted     = "trusted"
	OpAct         = "act"     // one of appapi's actions: Kind, ID, Arg
	OpPending     = "pending" // an alert ABA wants shown, or ""
	OpShown       = "shown"   // the app showed alert ID
	OpWelcomeDone = "welcome-done"
	OpSetupLeft   = "setup-left" // Left
	// OpWhatsNewSeen: the "What's new" card showed these items (IDs).
	OpWhatsNewSeen = "whats-new-seen"
)

// Request is one request: its op and what that op takes.
type Request struct {
	Op     string   `json:"op"`
	Ticket string   `json:"ticket,omitempty"`
	ID     string   `json:"id,omitempty"`
	Kind   string   `json:"kind,omitempty"`
	Arg    string   `json:"arg,omitempty"`
	Left   []string `json:"left,omitempty"`
	IDs    []string `json:"ids,omitempty"` // whats-new-seen
	UID    *uint32  `json:"uid,omitempty"` // mint
}

// Response is the answer.
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	// Refused: the request itself was refused (an action that isn't
	// allowed or doesn't check out), not that something broke.
	Refused bool            `json:"refused,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	// Stream: the CLI's output comes with this answer (a file descriptor).
	Stream bool `json:"stream,omitempty"`
}

// Info is what OpInfo says.
type Info struct {
	Full    bool     `json:"full"` // this connection holds a grant
	Version string   `json:"version"`
	Tour    []string `json:"tour"`
	Welcome bool     `json:"welcome"` // the welcome tour comes up by itself now
	// WhatsNew: the "What's new" card's items (package whatsnew), with a
	// grant; never with the welcome tour.
	WhatsNew []whatsnew.Item `json:"whatsNew"`
}

// Reveal is OpAct's result for phone-reveal: shown by the app in a window
// of its own, never on the page.
type Reveal struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	Title   string `json:"title,omitempty"`
	Text    string `json:"text,omitempty"`
}

// Minted is OpMint's result.
type Minted struct {
	Ticket string `json:"ticket"`
}

var ticketRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ValidTicket reports whether t is shaped like a ticket.
func ValidTicket(t string) bool { return ticketRe.MatchString(t) }

func newTicket() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // never: crypto/rand doesn't fail on these systems
	}
	return hex.EncodeToString(b[:])
}

// ticketKey is what's kept of a ticket: its hash (the grants file never
// holds one that works).
func ticketKey(t string) string {
	s := sha256.Sum256([]byte(t))
	return hex.EncodeToString(s[:])
}

// maxRequest is the most a request may be (an action's argument is at most
// 8 KB; the rest is small).
const maxRequest = 64 << 10
