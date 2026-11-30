# The desktop app on macOS and Linux (branch app-unix, 2026-11-30)

The Windows app (docs/app-phase0.md, `cmd/aba-app`) is one elevated
program: a WebView2 window whose host reads ABA's admin-only files itself
and runs `aba.exe … --json --yes` for every action. On macOS and Linux the
same page and the same bridge methods are used, but the privilege model
can't be copied: a browser engine has no business running as root there.
This is the design, then what was built and tested.

## Product rules kept from Windows

- Owner, 2026-11-28: the page may be read and clicked by programs running
  as the person (no extra confirms, no hidden data). Same here.
- The full view needs administrator rights; someone who isn't an
  administrator gets the locked view, whose one button asks for an
  administrator's password.
- Opened from the launcher: ABA asks for administrator rights first (UAC on
  Windows; polkit's password dialog on Linux, macOS's administrator prompt
  on a Mac).
- Opened by the service on a catch, for an administrator at the screen: the
  full view straight away, no prompt (on Windows the service hands the app
  the person's elevated token).
- Secrets (a bait wallet's key, the ntfy topic, the canary tokens' links)
  never go to the page: the app shows them in a native dialog of its own.
- The popups and the terminal stay: no WebKit, no desktop, the app failing
  to show its window in 30 s: the popup, as on Windows.

## The privilege model: the window runs as the person, the service answers

**Chosen:** the app (GUI, WebKit) runs as the person at the screen, with
their own rights. Everything that needs root (reading ABA's data, every
action) is asked of the service, which already runs as root, over a local
socket that checks who is on the other end. The service validates each
request exactly as the Windows app's bridge does (`appapi.Prepare`, IDs
checked against the files on disk) and runs the CLI itself.

**Rejected: the app as root.**

- X11 has no isolation between clients: any program on the display can
  read a root window's contents and type into it (XTest, XInput), so root
  would protect nothing on the screen, and would turn GTK and WebKitGTK
  (fonts, input methods, `GTK_MODULES`, GIO modules, GStreamer plugins, a
  JavaScript engine, all of it loading code chosen by the person's
  environment and files) into a way to become root.
- Wayland compositors and GTK don't want root clients: the Wayland socket
  lives in the person's `XDG_RUNTIME_DIR`, pkexec/sudo strip the display
  variables, and GTK refuses to run setuid.
- macOS doesn't support GUI programs as root (a root process in the
  person's window server session is unsupported and WKWebView there is
  untested territory); Apple's model is exactly a user-level app plus a
  privileged helper.
- On Windows the same question came out the other way only because the
  elevated host gets UIPI; phase 0 showed even there the WebView2 processes
  run de-elevated.

**The socket.** `/run/file-access-monitor-app/helper.sock` (Linux) and
`/var/run/file-access-monitor-app/helper.sock` (macOS), in a root-owned
folder (0755); the socket is 0666 (anyone may connect; what they may ask
is decided per connection). For each connection the service learns the
other end from the kernel: `SO_PEERCRED` on Linux; on macOS
`LOCAL_PEERCRED` (uid) and the audit token's pid (`LOCAL_PEERTOKEN`), with
the process's start time required to be before the connection was accepted
(a reused pid is refused); then the process's program as the kernel knows
it (`/proc/<pid>/exe`; `proc_pidpath` on macOS), which must be the
installed app and a root-owned file. Anyone may connect, so no one may
starve it: each account has at most 4 connections open and all other
accounts 16 together; root (`aba app grant`) and the app (its program, or a
process bound to a grant) have slots of their own; a request has to come
within 2 seconds.

**Grants.** A connection gets the full view only with a *grant*: a ticket of
32 random bytes that only root can mint, for one person (uid):

- on a catch, the service mints it for the administrator at the screen and
  hands it to the app it starts on its standard input (Linux: systemd opens
  a root-only file for it; macOS: a pipe from the service), never on a
  command line;
- from the launcher, the app asks for an administrator's password (Linux:
  `pkexec /usr/local/lib/file-access-monitor/aba-grant`, a root-owned
  script that only runs `aba app grant` for the person pkexec says asked;
  polkit's action with ABA's own words is for that program alone, so
  `pkexec aba <anything else>` gets polkit's generic prompt; macOS: an
  AppleScript `do shell script … with administrator privileges`), and the
  root `aba app grant` asks the service for a ticket and prints it to the
  app.

A ticket not used within 2 minutes is dropped. The first app process (of the
ticket's uid, running the installed app program) that presents it binds it
to itself (pid + start time); after that only that process may use it, for
as long as it runs (so it survives the service restarting, e.g. after an
update: grants are kept in a root-only file in the service's run folder).
Without a grant a connection may ask only for the locked view (which is
public data anyway).

**What a grant allows** is the bridge, nothing more: the read models
(`snapshot`, `alert`, `history`, `baits`, `settings`, `catalog`,
`trusted`), `act` (validated by `appapi.Prepare` with existence checks
against the disk, in the service), `phone-reveal`, `pending`, `shown`,
`welcome-done`, `setup-left`. No paths, commands or file names come from
the app except the few arguments `appapi.Prepare` checks (custom bait path,
trust pattern, NetShield site).

**Running actions.** The service starts the CLI as root, with the arguments
`Prepare` made, and hands the read end of its output to the app over the
socket (`SCM_RIGHTS`): the app reads the CLI's progress events and result
itself, as on Windows. Actions that stop or remove the service (`update`,
`uninstall`, `doctor --fix`) are started outside the service's lifetime
(Linux: `systemd-run`, like the updater; macOS: a new session): their
output still reaches the app after the service is gone, so the uninstall's
canary links (Private) arrive.

**Why this is sound.** Nothing running as the person can get root through
the app: it can only connect to the socket, and without a grant it gets
public data. A grant exists only after an administrator's password, or for
an administrator at the screen when ABA caught something. With a grant it
can do what the page can do (the owner's accepted rule), and every request
is checked in root's process, as Windows' bridge checks the page's. The
ticket is the secret: it only ever travels from root to the app (a
root-opened file, a pipe). The peer checks (uid, pid, start time, program)
are defence in depth that keep a stolen ticket from being used elsewhere,
not a guarantee that the process is the genuine app: a program of the
person's can start the real app with `LD_PRELOAD` (Linux) or
`DYLD_INSERT_LIBRARIES` (macOS, until the app is signed with the hardened
runtime), attach a debugger to it (allowed on Fedora, `ptrace_scope` 0), or
type into it on X11; with a password-given ticket that's the person's own
decision, and driving the open app is the owner's accepted case. Ubuntu's
Yama (`ptrace_scope` 1) and Wayland make that harder than on Windows.

What crosses to the person's side: the read models (as on Windows, the
page sees them), the CLI's output, and the secrets the app shows in a
window of its own (a bait wallet's key, the ntfy topic from
`phone-reveal`, the canary tokens' links after uninstall). On Windows those
stay in the elevated process; on macOS and Linux they pass through the
app, which runs as the person, so a program of theirs that's inside the
app's process could read them while they're shown.

## Opening the app on a catch

- macOS: the person at the screen is the owner of `/dev/console`; the app
  starts in their session as them (`launchctl asuser <uid> sudo -u #<uid>`),
  the ticket on its standard input.
- Linux: logind's sessions (`org.freedesktop.login1`) that are active,
  graphical (`x11`/`wayland`), local and of a person (`Class=user`). It
  starts as a system unit with the person's uid (`systemd-run --uid`, like
  the popups), stdin from a root-only file; with SELinux enforcing, in the
  person's own context.
- **Which screen (Linux), from what root can vouch for only** (security
  review of PR #72: the person's programs can set `DISPLAY` and
  `WAYLAND_DISPLAY` in their systemd manager and run a hidden compositor or
  X server; a stealer could have the full view opened there and drive it).
  The session's controller, as logind records it (`CONTROLLER=` in
  `/run/systemd/sessions/<id>`, its process from the system bus), is the
  compositor or X server that holds the session's screen and input
  devices. Wayland: the `wayland-N` socket in the person's run folder whose
  listener (`SO_PEERCRED`) is that controller or its parent (KDE's
  `kwin_wayland_wrapper`); X11: the X server's abstract socket
  (`@/tmp/.X11-unix/XN`, which can't be taken from a running server)
  answered by the controller, or by root's own X server for the display
  logind names. The service tells the app which process its screen must be
  (`ABA_DISPLAY_PID`); before it uses the ticket, the app connects itself,
  checks who answers, and on Wayland hands GTK that very connection
  (`WAYLAND_SOCKET`), so nothing can be swapped in between; if it doesn't
  match, the app ends at once and the popup shows. A screen that can't be
  vouched for (no controller: e.g. seatd instead of logind; or no matching
  socket) gets the locked view (an administrator's password needed) and
  the popup at once; "shown" counts only from an app on a vouched-for
  screen. macOS needs none of this: `launchctl asuser` takes the console
  session from the owner of `/dev/console`, and nothing of the person's
  says which screen.
- Administrators only get a ticket: polkit's administrators on Linux, as
  its rules say (the first `addAdminRule`: Debian/Ubuntu `sudo` and
  `admin`, Fedora/Arch `wheel`; openSUSE's is root itself, so no one is and
  every catch opens the locked view); macOS: in `admin`. Others get the
  locked view.
- Already open for that person with a grant: the alert goes to it
  (`pending`), no second window. A copy open without one (the locked view):
  the popup, no second start (which would only end, its ticket wasted). The
  app says `shown` over the socket once its window is up; no `shown` in 30
  s, or it ends (any exit code on macOS and Linux): the popup.

## The window

Wails v2.17.1 as a library, as on Windows, with cgo (it needs it there):
WKWebView on macOS, WebKitGTK 4.1 on Linux (`-tags webkit2_41`: Ubuntu
24.04+ has only 4.1). Same embedded page, same CSP and headers.

- Guard: Wails already refuses bridge calls from any origin but the app's
  page (`wails://wails`) on both systems. On top, the app's own guard
  (cgo) cancels navigations away from the page, new windows and downloads,
  and denies permission requests: Linux through WebKitGTK's
  `decide-policy`, `create`, `permission-request` and the context's
  `download-started` signals; macOS by putting itself in front of Wails'
  `WKNavigationDelegate`/`WKUIDelegate`. DevTools stay off (production
  build). The self-test checks it, as on Windows.
- WebGL: WKWebView has it (also in a VM: the paravirtual GPU). WebKitGTK in
  a VM or without a GPU driver uses Mesa's llvmpipe (software): the page
  picks its light scene there, as with WebView2's software renderer. No
  WebGL at all: the page works without the 3D (the self-test reports it).
- Single instance: Wails' lock (D-Bus on Linux, a distributed notification
  on macOS) brings the open window forward.

## Building, packaging, updating, removing

- cgo means building on each system: CI builds the app on macOS (arm64 and
  amd64 with `clang -arch`, minimum macOS 14, like the release) and on Linux
  runners of each architecture (Ubuntu 22.04: glibc 2.35, so it runs on
  Ubuntu 22.04+, Debian 12+, Fedora 39+). No cross-compiling.
- Release files: `aba-app_<tag>_linux_<arch>` and
  `aba-app_<tag>_darwin_<arch>`, in the signed `SHA256SUMS-linux.txt` /
  `SHA256SUMS-macos.txt`, like the Windows app in `SHA256SUMS.txt`.
- Linux: the .deb/.rpm and the tarball carry the app
  (`/usr/lib/a-better-antivirus/aba-app` in the packages) and recommend
  WebKitGTK (`libwebkit2gtk-4.1-0` / `webkit2gtk4.1`), so a server without a
  desktop doesn't pull GTK in. `aba install` copies it to
  `/usr/local/lib/file-access-monitor/aba-app` (only a copy root put there:
  every folder on the way root's alone; otherwise it fetches the release's,
  checked against the signed list), and writes the launcher entry
  (`/usr/local/share/applications/aba.desktop`) and icon
  (`/usr/local/share/icons/hicolor/256x256/apps/aba.png`).
- macOS: the .pkg puts `ABA.app` in `/Applications` (root's, so the person
  can't change what's inside; the service also checks the bundle is root's
  before starting it). `aba install`, updates and uninstall make or take
  apart the bundle in ABA's root-only folder on the same volume and swap it
  in or out whole (`renamex_np` `RENAME_SWAP` / `RENAME_EXCL`), since the
  admin group may rename what's in `/Applications`. Unsigned like the rest for now; notarization comes
  with the Developer ID certificates.
- Updates bring the app with the program (update.Download/Apply, as on
  Windows); an install without it gets its version's (KeepApp).
  `aba-app.off` next to the program, or `ABA_NO_APP=1` at install, leaves it
  out.
- `aba uninstall` removes the app, the launcher entry and icon (Linux) or
  `/Applications/ABA.app` (macOS).

## Status (2026-11-30)

Built: `internal/apphelp` (the socket, peer checks, grants, actions with
their output handed over), the service's side (`internal/service/app_unix.go`,
logind/console sessions in `internal/session/app_*.go`), `aba app grant`,
the app's host for macOS and Linux (`cmd/aba-app/*_unix.go`, guards in
`guard_linux.c` / `guard_darwin.m`), the page's words and paths per system
(`frontend/js/os.js`), install/update/uninstall of the app
(`internal/install/app_*.go`, `internal/update/app_unix.go`), the release
files and packages (`.goreleaser-linux.yaml`, `scripts/release-macos.sh`,
`scripts/appbundle`), CI (`.github/workflows/app.yml` job `unix`: builds
for darwin arm64+amd64 and linux amd64+arm64, unit tests, the self-test
under Xvfb and on a Mac, the unsigned .pkg).

Tested for real (screenshots in `~/aba-vm-lab/app-unix/`):

| | Ubuntu 24.04, GNOME (Wayland and X11) | macOS 26.6 |
|---|---|---|
| installed from the package (.deb / .pkg), launcher entry / ABA.app | yes | yes |
| opened from the launcher: admin password, then the welcome tour | yes (polkit) | yes (Spotlight, macOS prompt) |
| `aba test` and a fake stealer: the service opens the app on the catch, full view, no password | yes (both sessions) | yes |
| already open: the catch goes to the open window | yes | yes |
| Kill it from the app | yes | yes |
| tour: NetShield turned on from it; the safe test from it | yes | (tour skipped) |
| Settings › NetShield, wording ("computer" / "Mac") | yes | yes |
| locked view; password declined → locked; "Open ABA" → full | yes | – |
| a program of the person's on the socket gets only the locked view; minting is root's | yes | – |
| uninstall from the app: everything gone, the app closes itself | yes | yes |

Found and fixed on the way: WebKitGTK's `enable-javascript-markup` setting
takes every script out of the page; WebKitGTK names every renderer "Apple
GPU" (the app asks EGL, and draws the light scene on llvmpipe); macOS starts
apps from Launchpad/Spotlight without arguments (that now means
`--elevate`); the window is sized to the screen; the traffic lights scale
with the page.

Security review of PR #72, re-tested in the same VMs (screenshots
`~/aba-vm-lab/app-unix/linux/r*.png`, `mac/r10-mac-full.png`):

- GNOME Wayland: a catch vouches for gnome-shell (logind's controller) and
  opens the full view through the very connection the app checked. With
  the real socket renamed, a fake listener at `wayland-0` and
  `WAYLAND_DISPLAY`/`DISPLAY=:99` set in the person's systemd: the service
  still picks the compositor's socket (the fake one is only probed). The
  app started by hand with a ticket and the fake socket: refuses (exit 3)
  before it uses the ticket. With no socket the compositor answers: locked
  view and the popup, no ticket. A locked copy open: the popup, no second
  start.
- GNOME on Xorg: Xorg (the controller) vouched for through its abstract
  socket; a planted `DISPLAY=:99` ignored.
- polkit: `pkexec …/aba doctor` gets polkit's generic prompt; the launcher
  (`aba-grant`) gets ABA's, and gives the full view.
- Socket: one account flooding it holds at most 4 connections, dropped
  after 2 s; root's `aba app grant` still answered.
- macOS: the catch opens the full view (audit-token pid, proc_pidpath,
  root-owned program on binding); an update swaps a new ABA.app in from the
  root-only folder (new inode, valid signature, staging folder empty, the
  open app keeps running); uninstall leaves nothing, folders included.
- Residual (documented above): a program of the person's can still drive
  an app that's open on the real screen (the owner's accepted case), and
  can show the person an "Open ABA" password prompt of its own making on
  Linux/macOS, as it could any admin prompt.

Not done yet:

- Fedora (SELinux: the app's unit is started in the person's own context,
  untested), KDE, and a second person signed in at the same time.
- `aba update` bringing the app, and `update.KeepApp` fetching it, need a
  real release (unit tests cover Download/Apply/rollback with the app).
- The popup's "Show full report" opening the app on Linux/macOS (written,
  not tried in a VM). On macOS an alert that comes while the welcome tour is
  open waits until the tour is closed (the same on every system).
- Signing and notarization of ABA.app (with the Developer ID certificates:
  `scripts/release-macos.sh` signs it when they're there; the update path
  re-seals the bundle ad hoc only when the program isn't signed).
- `ci.yml` (packages job) and `release.yml` changes run only on a pull
  request / a tag: not run there yet. `scripts/packages-linux.sh` itself
  passed in the Ubuntu VM against a snapshot with the app (10 files, the app
  in the .deb and tarball, installed from the package, nothing left after
  `apt remove`).
