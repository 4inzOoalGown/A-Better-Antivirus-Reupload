//go:build linux || darwin

// Command aba-app on macOS and Linux (docs/app-unix.md): the same page as
// on Windows, in WKWebView or WebKitGTK, hosted by Wails v2. Unlike on
// Windows the app never runs as an administrator: its window runs as the
// person at the screen, and everything that needs root (ABA's data, every
// action) it asks of the service over its socket (package apphelp), which
// checks each request. The full view needs a grant: a ticket the service
// hands the app it opens on a catch (on its standard input, --from-service),
// or that `aba app grant` gets for it after an administrator's password
// (--elevate, what the launcher passes; the locked view's "Open ABA").
//
//	aba-app [--elevate] [--alert <id> [--from-service]] [--selftest [--selftest-out <file>]] [--debug-log <file>]
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/logger"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
	"github.com/vulnix0x4/a-better-antivirus/internal/apphelp"
)

var version = "dev"

var trace = func(string, ...any) {}

func main() {
	alert := flag.String("alert", "", "alert ID to open")
	selftest := flag.Bool("selftest", false, "check the app works and is locked down, then exit")
	selftestOut := flag.String("selftest-out", "", "also write the self-test report here")
	flag.Bool("probe", false, "(Windows only)")
	debugLog := flag.String("debug-log", "", "write start-up steps to this file")
	elevate := flag.Bool("elevate", false, "ask for an administrator's password first (the launcher's ABA)")
	fromService := flag.Bool("from-service", false, "started by the service for --alert (its ticket on standard input)")
	flag.Parse()
	// macOS starts an app from Launchpad, Spotlight, the Dock or Finder
	// with no arguments at all: that's the launcher, as --elevate is on
	// Linux (the desktop entry passes it) and Windows (the Start menu's).
	if goruntime.GOOS == "darwin" && flag.NFlag() == 0 && flag.NArg() == 0 {
		*elevate = true
	}
	if *debugLog != "" {
		if f, err := os.Create(*debugLog); err == nil {
			trace = func(f2 string, args ...any) {
				fmt.Fprintf(f, time.Now().Format("15:04:05.000 ")+f2+"\n", args...)
				f.Sync()
			}
		}
	}
	a := &App{version: version, selftest: *selftest, selftestOut: *selftestOut, fromService: *fromService,
		guard: newGuard(), done: make(chan int, 1), client: &apphelp.Client{}, looks: newLooks()}
	if *alert != "" {
		if !appapi.ValidAlertID(*alert) {
			fmt.Fprintf(os.Stderr, "aba-app: not an alert ID: %q\n", *alert)
			os.Exit(1)
		}
		a.alert = *alert
	}
	if *fromService {
		a.client.Ticket = readTicket(os.Stdin)
		trace("ticket from the service: %v", a.client.Ticket != "")
		if a.client.Ticket != "" {
			// The full view only on the screen the service vouched for.
			if err := pinDisplay(); err != nil {
				trace("screen not as the service said: %v", err)
				fmt.Fprintln(os.Stderr, "aba-app: not opening on this screen:", err)
				os.Exit(3) // the service shows the popup instead
			}
		}
	}
	a.refresh()
	trace("service: %v, full: %v", a.serviceErr, a.mode == "full")
	debugPage(a.selftest || *debugLog != "")
	a.gl = glRenderer()
	trace("OpenGL renderer: %q", a.gl)
	// From the launcher (or the popup's "Show full report"): an
	// administrator's password first, before any window, as UAC on Windows.
	// Not when a copy is open already: that one comes forward instead.
	if *elevate && a.mode != "full" && a.serviceErr == nil && !a.selftest && !otherCopyOpen() {
		if err := a.askAdmin(); err != nil {
			trace("administrator prompt: %v", err)
		}
	}
	os.Exit(a.run())
}

// readTicket reads the service's ticket from r (a file systemd opened, or a
// pipe), waiting a moment at most.
func readTicket(r io.Reader) string {
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReaderSize(io.LimitReader(r, 256), 256).ReadString('\n')
		got <- strings.TrimSpace(line)
	}()
	select {
	case t := <-got:
		if apphelp.ValidTicket(t) {
			return t
		}
	case <-time.After(3 * time.Second):
	}
	return ""
}

// App is the running app; API (the methods the page may call) wraps it.
type App struct {
	version, alert string
	mu             sync.Mutex
	mode           string // "full" (a grant) or "locked"
	info           apphelp.Info
	serviceErr     error
	selftest       bool
	fromService    bool
	selftestOut    string
	guard          *guard
	client         *apphelp.Client
	ctx            context.Context
	report         map[string]any
	done           chan int
	finished       bool
	logLines       []string
	pending        []string // alerts a second start asked for
	act            *appapi.Actor
	gl             string // the OpenGL renderer here (glRenderer)
	uninstalled    atomic.Bool
	looks          *looks // the theme, language and text size (Settings › Display)
}

// refresh asks the service what this app may see.
func (a *App) refresh() {
	in, err := a.client.Info()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.info, a.serviceErr = in, err
	a.mode = "locked"
	if err == nil && in.Full {
		a.mode = "full"
	}
}

func (a *App) full() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.mode == "full"
}

// askAdmin gets a ticket after an administrator's password (askTicket:
// pkexec, or macOS's administrator prompt).
func (a *App) askAdmin() error {
	t, err := askTicket()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.client.Ticket = t
	a.mu.Unlock()
	a.refresh()
	if !a.full() {
		return errors.New("the service didn't take the ticket")
	}
	return nil
}

func (a *App) run() int {
	ffs := frontendFS()
	idx, err := fs.ReadFile(ffs, "index.html")
	if err != nil {
		return a.fatal(err)
	}
	csp, err := contentSecurityPolicy(idx)
	if err != nil {
		return a.fatal(err)
	}
	headers := securityHeaders(csp)
	if a.selftest {
		go func() {
			time.Sleep(90 * time.Second)
			a.finish(map[string]any{"ok": false, "error": "timed out waiting for the page"})
		}()
	}
	opts := &options.App{
		Title:  "ABA",
		Width:  1440,
		Height: 900,
		// Smaller than on Windows: a 13-inch Mac at its default resolution
		// has 1440x900 points, minus the menu bar and the Dock. The page
		// scales itself to whatever the window is (app.js layout).
		MinWidth:  960,
		MinHeight: 600,
		// Linux: the page draws its own title bar and buttons, as on
		// Windows. macOS: the usual traffic lights over the page (it leaves
		// room for them, data-os="darwin").
		Frameless:        goruntime.GOOS == "linux",
		StartHidden:      true,
		BackgroundColour: windowColour(a.looks.dark()),
		AssetServer: &assetserver.Options{
			Assets: ffs,
			Middleware: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					for k, v := range headers {
						w.Header().Set(k, v)
					}
					next.ServeHTTP(w, r)
				})
			},
		},
		Bind:                     []any{&API{a}},
		OnStartup:                a.startup,
		Logger:                   (*appLogger)(a),
		LogLevel:                 logger.WARNING,
		LogLevelProduction:       logger.WARNING,
		EnableDefaultContextMenu: false,
		DragAndDrop:              &options.DragAndDrop{EnableFileDrop: false, DisableWebViewDrop: true},
		Linux: &linux.Options{
			ProgramName:      "aba-app",
			Icon:             appIcon,
			WebviewGpuPolicy: linux.WebviewGpuPolicyOnDemand,
		},
		Mac: &mac.Options{
			TitleBar: mac.TitleBarHiddenInset(),
			// (no Appearance: the window follows the system's light or
			// dark, and so does the page when it's set to follow it)
			About: &mac.AboutInfo{Title: "ABA", Message: "A Better Antivirus " + a.version},
		},
	}
	if !a.selftest {
		opts.SingleInstanceLock = &options.SingleInstanceLock{UniqueId: "com.fileaccessmonitor.aba-app", OnSecondInstanceLaunch: a.second}
	}
	trace("wails.Run")
	if err := wails.Run(opts); err != nil {
		return a.fatal(err)
	}
	select {
	case code := <-a.done:
		return code
	default:
		if a.selftest {
			a.finish(map[string]any{"ok": false, "error": "window closed before the self-test ended"})
			return <-a.done
		}
		return 0
	}
}

// second: ABA was opened again while this copy is open (the launcher, the
// popup): this one comes forward, with the alert it was asked for.
func (a *App) second(d options.SecondInstanceData) {
	trace("second start: %q", d.Args)
	for i, arg := range d.Args {
		if (arg == "--alert" || arg == "-alert") && i+1 < len(d.Args) && appapi.ValidAlertID(d.Args[i+1]) {
			a.mu.Lock()
			a.pending = append(a.pending, d.Args[i+1])
			a.mu.Unlock()
		}
	}
	if a.ctx != nil {
		runtime.WindowUnminimise(a.ctx)
		runtime.WindowShow(a.ctx)
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	trace("startup")
	go func() {
		a.guard.attach(ctx, "")
		err := a.guard.wait(0)
		trace("guard: %v", err)
		if err != nil {
			a.fatal(err) // fail closed: nothing shown unguarded
			return
		}
		fitScreen(ctx)
		runtime.WindowShow(ctx)
		a.markShown()
	}()
}

// fitScreen makes the window fit the screen it's on (less room for the
// menu bar, the Dock or a panel), centred, when 1440x900 doesn't.
func fitScreen(ctx context.Context) {
	screens, err := runtime.ScreenGetAll(ctx)
	if err != nil || len(screens) == 0 {
		return
	}
	s := screens[0]
	for _, sc := range screens {
		if sc.IsCurrent {
			s = sc
			break
		}
	}
	w, h := windowSize(s.Size.Width, s.Size.Height)
	trace("screen %dx%d: window %dx%d", s.Size.Width, s.Size.Height, w, h)
	if w > 0 && h > 0 {
		runtime.WindowSetSize(ctx, w, h)
		runtime.WindowCenter(ctx)
	}
}

// windowSize is the window for a screen of sw x sh: 1440x900 where that
// fits, else what does (0, 0: leave it as it is).
func windowSize(sw, sh int) (int, int) {
	if sw <= 0 || sh <= 0 {
		return 0, 0
	}
	w, h := min(1440, sw-48), min(900, sh-120)
	if w == 1440 && h == 900 {
		return 0, 0
	}
	return max(w, 960), max(h, 600)
}

// markShown tells the service, which opened this app for an alert, that the
// person has it in front of them: no popup.
func (a *App) markShown() {
	if a.alert == "" || !a.full() || a.selftest {
		return
	}
	err := a.client.Get(apphelp.Request{Op: apphelp.OpShown, ID: a.alert}, nil)
	trace("shown: %v", err)
}

// fatal tells the person (or the self-test) and ends the app. Opened by the
// service for a catch, it just ends: the service shows the popup then.
func (a *App) fatal(err error) int {
	trace("fatal: %v", err)
	if a.selftest {
		a.finish(map[string]any{"ok": false, "error": err.Error()})
		os.Exit(1)
	}
	fmt.Fprintln(os.Stderr, "ABA can't open:", err)
	if !(a.fromService && a.alert != "") {
		tellCantOpen(err)
	}
	os.Exit(1)
	return 1
}

// finish writes the self-test report (once) and ends the app.
func (a *App) finish(r map[string]any) {
	a.mu.Lock()
	if a.finished {
		a.mu.Unlock()
		return
	}
	a.finished = true
	r["version"] = a.version
	r["mode"] = a.mode
	r["os"] = goruntime.GOOS
	r["engine"] = engineName()
	r["guard"] = a.guard.status()
	r["permissionsDenied"] = permissionsDenied()
	r["glRenderer"] = a.gl
	if t := pageTrouble(); t != "" {
		r["pageTrouble"] = t
	}
	if a.serviceErr != nil {
		r["service"] = a.serviceErr.Error()
	}
	if len(a.logLines) > 0 {
		r["log"] = a.logLines
	}
	a.mu.Unlock()
	b, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(b))
	if a.selftestOut != "" {
		os.WriteFile(a.selftestOut, append(b, '\n'), 0o644)
	}
	code := 1
	if ok, _ := r["ok"].(bool); ok {
		code = 0
	}
	a.done <- code
	if a.ctx != nil {
		go runtime.Quit(a.ctx)
	}
}

// appLogger keeps Wails' warnings and errors for the self-test report.
type appLogger App

func (l *appLogger) add(level, msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.logLines) < 50 {
		l.logLines = append(l.logLines, level+": "+strings.TrimSpace(msg))
	}
}
func (l *appLogger) Print(string)     {}
func (l *appLogger) Trace(string)     {}
func (l *appLogger) Debug(string)     {}
func (l *appLogger) Info(string)      {}
func (l *appLogger) Warning(m string) { l.add("warning", m) }
func (l *appLogger) Error(m string)   { l.add("error", m) }
func (l *appLogger) Fatal(m string)   { l.add("fatal", m) }
