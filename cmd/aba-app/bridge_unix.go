//go:build linux || darwin

package main

import (
	"context"
	"encoding/json"
	goruntime "runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/apphelp"
	"github.com/vulnix0x4/a-better-antivirus/internal/whatsnew"
)

// The bridge on macOS and Linux: the same methods as on Windows
// (bridge_windows.go, internal/appapi/CONTRACT.md), answered by the service
// over its socket. The page is not trusted (it may be read and clicked by
// programs running as the person, as on Windows); the service checks every
// request, and this side only passes them on.

const lockedMsg = "this needs administrator rights: use Open ABA"

// API is what the page may call (bound by Wails as window.go.main.API).
type API struct{ a *App }

// Info is the page's starting point. It waits until the guard is in place.
type Info struct {
	Mode     string      `json:"mode"`
	Elevated bool        `json:"elevated"`
	Version  string      `json:"version"`
	Alert    string      `json:"alert,omitempty"`
	Runtime  string      `json:"runtime"`
	Guard    GuardStatus `json:"guard"`
	Selftest bool        `json:"selftest"`
	Probe    bool        `json:"probe"`
	Welcome  bool        `json:"welcome"`
	Tour     []string    `json:"tour"`
	// WhatsNew is the "What's new" card's items (package whatsnew, from
	// ABA's service); WhatsNewSeen says they were shown.
	WhatsNew []whatsnew.Item `json:"whatsNew"`
	// Prefs: the theme, language and text size picked in Settings ›
	// Display; Lang the language the app speaks now (the picked one, or
	// the system's if ABA has it).
	Prefs Prefs  `json:"prefs"`
	Lang  string `json:"lang"`
	// SystemTheme: the system's light or dark where the page can't tell
	// (Linux: WebKitGTK may not follow the desktop's setting).
	SystemTheme string `json:"systemTheme,omitempty"`
	// OS is "darwin" or "linux": the page's wording and paths follow it.
	OS string `json:"os"`
	// Service: why ABA's service didn't answer ("" when it did).
	Service string `json:"service,omitempty"`
	// SoftwareGL: this machine draws without a GPU (the page can't tell:
	// WebKit hides the renderer's name); the page draws its light scene.
	SoftwareGL bool   `json:"softwareGL,omitempty"`
	GL         string `json:"gl,omitempty"`
}

func (p *API) Info() Info {
	a := p.a
	trace("page: Info")
	a.guard.wait(15 * time.Second)
	a.mu.Lock()
	defer a.mu.Unlock()
	in := Info{Mode: a.mode, Elevated: a.mode == "full", Version: a.version, Alert: a.alert, Runtime: engineName(),
		Guard: a.guard.status(), Selftest: a.selftest, Tour: []string{}, WhatsNew: []whatsnew.Item{}, OS: goruntime.GOOS,
		Prefs: a.looks.prefs(), Lang: a.looks.lang()}
	if goruntime.GOOS == "linux" {
		in.SystemTheme = a.looks.theme
	}
	if a.serviceErr != nil {
		in.Service = a.serviceErr.Error()
	}
	in.GL, in.SoftwareGL = a.gl, softwareGL(a.gl)
	if a.mode == "full" && !a.selftest {
		in.Tour, in.Welcome = a.info.Tour, a.info.Welcome
		if in.Tour == nil {
			in.Tour = []string{}
		}
		if a.info.WhatsNew != nil && !in.Welcome {
			in.WhatsNew = a.info.WhatsNew
		}
	}
	return in
}

// SetPrefs keeps the page's look (Settings › Display) in the person's own
// settings folder: the app runs as them, so whatever it writes there they
// could have written themselves.
func (p *API) SetPrefs(theme, lang string, zoom int) PrefsResult {
	return p.a.looks.set(theme, lang, zoom, true)
}

func (p *API) raw(op, id string) (json.RawMessage, error) {
	if !p.a.full() {
		return nil, errLocked
	}
	return p.a.client.Raw(apphelp.Request{Op: op, ID: id})
}

type lockedError struct{}

func (lockedError) Error() string { return lockedMsg }

var errLocked error = lockedError{}

func (p *API) Snapshot() (json.RawMessage, error) { return p.raw(apphelp.OpSnapshot, "") }
func (p *API) History() (json.RawMessage, error)  { return p.raw(apphelp.OpHistory, "") }
func (p *API) Baits() (json.RawMessage, error)    { return p.raw(apphelp.OpBaits, "") }
func (p *API) Settings() (json.RawMessage, error) { return p.raw(apphelp.OpSettings, "") }
func (p *API) Catalog() (json.RawMessage, error)  { return p.raw(apphelp.OpCatalog, "") }
func (p *API) Trusted() (json.RawMessage, error)  { return p.raw(apphelp.OpTrusted, "") }

func (p *API) Alert(id string) (json.RawMessage, error) {
	if !appapi.ValidAlertID(id) {
		return nil, errLocked
	}
	return p.raw(apphelp.OpAlert, id)
}

// Locked is the locked view (anyone may see it): the status file anyone
// may read, or the service's copy of it.
func (p *API) Locked() any {
	a := p.a
	if l := appapi.LoadLocked(a.version, a.alert); l != nil && l.State != "" && l.State != "unknown" {
		return l
	}
	if v, err := a.client.Raw(apphelp.Request{Op: apphelp.OpLocked, ID: a.alert}); err == nil {
		return v
	}
	return appapi.LoadLocked(a.version, a.alert)
}

// OpenElevated (the locked view's "Open ABA"): an administrator's password,
// then the full view in this same window.
func (p *API) OpenElevated() string {
	a := p.a
	if a.full() {
		return ""
	}
	if a.serviceErr != nil {
		a.refresh()
		if a.serviceErr != nil {
			return "ABA's service isn't running, so ABA can't open (" + a.serviceErr.Error() + ")."
		}
	}
	if err := a.askAdmin(); err != nil {
		return "ABA didn't get administrator rights (" + err.Error() + ")."
	}
	go runtime.WindowReloadApp(a.ctx)
	return ""
}

// actor runs the page's actions through the service.
func (a *App) actor() *appapi.Actor {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.act == nil {
		a.act = &appapi.Actor{
			Remote: func(ctx context.Context, kind, id, arg string, line func(string)) error {
				return a.client.Act(ctx, kind, id, arg, line)
			},
			Reveal: func() appapi.Result {
				r, err := a.client.Reveal()
				if err != nil {
					return appapi.Result{OK: false, Message: err.Error()}
				}
				res := appapi.Result{OK: r.OK, Message: r.Message}
				if r.Text != "" {
					res.Private = &appapi.Private{Title: r.Title, Text: r.Text}
				}
				return res
			},
		}
	}
	return a.act
}

// Act runs one of appapi's actions (checked and run by the service).
func (p *API) Act(kind, id, arg string) appapi.Result {
	a := p.a
	if !a.full() {
		return appapi.Result{OK: false, Message: lockedMsg}
	}
	if a.selftest {
		return appapi.Result{OK: false, Message: "not during the self-test"}
	}
	res := a.actor().Act(kind, id, arg)
	if res.Private != nil {
		// A secret: in a window of the app's own, never on the page.
		err := showPrivate(res.Private.Title, res.Private.Text)
		res.Private = nil
		if err != nil && kind != appapi.ActUninstall {
			return appapi.Result{OK: false, Message: "Couldn't show it: " + err.Error()}
		}
	}
	if kind == appapi.ActUninstall && res.OK {
		a.uninstalled.Store(true)
		go func() {
			time.Sleep(8 * time.Second)
			runtime.Quit(a.ctx)
		}()
	}
	return res
}

// Progress is what the running action has said so far.
func (p *API) Progress() appapi.Progress {
	if !p.a.full() {
		return appapi.Progress{Events: []appapi.Event{}}
	}
	return p.a.actor().Progress()
}

const maxCopy = 256 << 10

// Copy puts text on the clipboard.
func (p *API) Copy(text string) bool {
	if !p.a.full() || len(text) > maxCopy || !utf8.ValidString(text) || strings.ContainsRune(text, 0) {
		return false
	}
	return runtime.ClipboardSetText(p.a.ctx, text) == nil
}

// Pending is an alert to show now: one a second start asked for, or one the
// service has for this app ("" if none).
func (p *API) Pending() string {
	a := p.a
	if !a.full() {
		return ""
	}
	a.mu.Lock()
	if len(a.pending) > 0 {
		id := a.pending[0]
		a.pending = a.pending[1:]
		a.mu.Unlock()
		return id
	}
	a.mu.Unlock()
	var id string
	if a.client.Get(apphelp.Request{Op: apphelp.OpPending}, &id) != nil || !appapi.ValidAlertID(id) {
		return ""
	}
	// The service waits to hear it was shown (else: the popup).
	a.client.Get(apphelp.Request{Op: apphelp.OpShown, ID: id}, nil)
	return id
}

// WelcomeDone: the welcome tour was seen or skipped.
func (p *API) WelcomeDone() bool {
	if !p.a.full() || p.a.selftest {
		return false
	}
	var ok bool
	return p.a.client.Get(apphelp.Request{Op: apphelp.OpWelcomeDone}, &ok) == nil && ok
}

// WhatsNewSeen: the "What's new" card showed these items; they don't come
// up again (ABA's service keeps the list, admin-only).
func (p *API) WhatsNewSeen(ids []string) bool {
	if !p.a.full() || p.a.selftest || len(ids) > 64 {
		return false
	}
	var ok bool
	return p.a.client.Get(apphelp.Request{Op: apphelp.OpWhatsNewSeen, IDs: ids}, &ok) == nil && ok
}

// SetupLeft: the welcome tour was gone through; left is what it still owes.
func (p *API) SetupLeft(left []string) bool {
	if !p.a.full() || p.a.selftest {
		return false
	}
	if left == nil {
		left = []string{}
	}
	var ok bool
	return p.a.client.Get(apphelp.Request{Op: apphelp.OpSetupLeft, Left: left}, &ok) == nil && ok
}

// SelftestDone takes the page's report, adds what Go knows and decides.
func (p *API) SelftestDone(report string) {
	a := p.a
	if !a.selftest {
		return
	}
	var page map[string]any
	if err := json.Unmarshal([]byte(report), &page); err != nil {
		page = map[string]any{"error": "bad report: " + err.Error()}
	}
	time.Sleep(500 * time.Millisecond)
	g := a.guard.status()
	problems := selftestProblemsUnix(a.mode, page, g)
	a.finish(map[string]any{"ok": len(problems) == 0, "problems": problems, "page": page})
}

// Probe and ProbeConfirm are Windows' (the VM check of what lower programs
// can do to an elevated window); nothing to count here.
func (p *API) Probe(kind string) ProbeCounts { return ProbeCounts{} }
func (p *API) ProbeConfirm() ProbeCounts     { return ProbeCounts{} }

// ProbeCounts as on Windows.
type ProbeCounts struct {
	Clicks  int    `json:"clicks"`
	Keys    int    `json:"keys"`
	Confirm string `json:"confirm,omitempty"`
}
