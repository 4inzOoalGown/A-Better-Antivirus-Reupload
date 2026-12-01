# Browser hijack: the genuine browser opening its fake profile

Roadmap item 3. Stealers that want the cookies and passwords a Chromium browser
guards with App-Bound Encryption (Chrome 127+, Edge, Brave) can't decrypt them
from their own process: the browser's elevation service only answers the
browser itself. So the strongest public tools, and the stealers that copy
them, run their code **inside the genuine, signed browser**, and that code reads
every profile's databases from there. ABA plants a fake profile (`Profile 23`
or similar) inside each real browser's own data folder. The browser itself
never opens it (it only opens the profiles listed in its `Local State`), so
the browser opening it means code that isn't the browser's is running in it.

The policy (`internal/engine/host.go`, since #34) decides by which browser it is:

| the browser that opened the fake profile | ABA does |
|---|---|
| created suspended and never ran as a browser, started hidden, with no window on your screen, started with windowless switches, or started by a program ABA would stop itself | **critical, frozen whole** (main process and everything it started) inside the open, with what started it; the starter's internet is cut |
| the browser window you're using (a window on screen, or visibility unknown, started normally) | **critical, kept running**: every window of that browser loses its internet until you say so. Freezing it would lose your tabs and unsaved work, and it isn't where a stealer keeps what it took. **The program that put its code in is frozen and cut off** (new on this branch, see below) |
| already exited when ABA looked | critical, reported; nothing to freeze |

This document is the evidence that it does what it says on real tools, and
that a normal PC never trips it. The owner's bar: "only if it actually works
perfectly".

## What the tools really do

Read from the source of the public tools (not guessed):

- **ChromElevator** (xaitax/Chrome-App-Bound-Encryption-Decryption, v0.20.0,
  the reference ABE bypass, ARM64 and x64): `CreateProcessW(browser,
  CREATE_SUSPENDED)` with default startup info, reflectively loads its payload
  into that browser with direct syscalls, asks the elevation service for the
  App-Bound key, then walks **every folder in `User Data` that has
  `Network\Cookies` or `Login Data`** (`src/payload/payload_main.cpp`) and reads
  the databases from inside the browser. The fake profile has both, so it is
  read, by the browser's PID.
- Tools that only fetch the **key** from inside the browser (chrome-key-dll,
  rookie-cookies' COM-injection path, Glove-style IElevator calls) and read the
  databases from their own process: the reader is the stealer, which the
  ordinary bait rules catch (it goes through the fake profile, or any other
  bait, itself).
- **Memory readers** (ChromeKatz-style, StealC's reimplementation) read cookies
  out of the running browser's memory without opening a file. The fake profile
  is never loaded, so this trap can't see them; the stealer is caught only if it
  touches another bait (it usually does: stealers take more than one browser).
- **Debugger-assisted** key theft (VoidStealer v2: hidden suspended browser,
  attach as a debugger, breakpoint on the key) leaves the browser opening only
  its real profiles; the stealer then reads the databases itself (bait rules).
- **Remote debugging** of the real profile: closed by Chrome 136 (see the
  roadmap note); a copied profile is read by the stealer itself.

So the host trap is for the in-browser readers, and the bait rules cover the
rest.

## Lab results

ABA: `main` ea78d85 installed with the real `ABA-Setup.exe` from CI
(installer.yml run 46404831539), preset Balanced. The tools were run as the
desktop user from Downloads, the way a stealer runs. Evidence:
`~/aba-vm-lab/traps-wave-b/` (RESULTS.md and the per-run folders).

### Real tool: ChromElevator v0.20.0

| lab | browser | result |
|---|---|---|
| Arm (VMware) | Chrome 158.0.8127.89, Edge 158.0.4370.33, Brave 1.100.59 (158) | **9 of 9 runs caught**: each browser 3 times (twice with nothing open, once with the person's own window of that browser already open, which was left alone). Every run: App-Bound key decrypted, real `Default` read, then the fake profile → **instant freeze 132–235 ms after the open** of the whole browser copy it started, `chromelevator_arm64.exe` and `cmd.exe`; `aba kill` ended all of them each time |
| x64 (QEMU) | Edge 158.0.4370.45 | the tool **still works** on Edge 158: App-Bound key and Copilot key decrypted, the real `Default` profile's cookies read, then `Profile 23` → **instant freeze** (inside the open) of the whole Edge it started, `chromelevator_x64.exe` and its `cmd.exe`; starter's internet cut. Alert: "an Edge started suspended by chromelevator_x64.exe". `aba kill` ended all of them. |

### The same technique, every way in (hijacktest, lab tool)

`hijacktest` reproduces the pattern with each starting state: remote code in the
genuine browser that does `CreateFileW(GENERIC_READ)` + `ReadFile` on a
fake-profile database.

| lab | how the browser was got | result |
|---|---|---|
| x64, Edge 158 | created suspended (`spawn`) | instant freeze, browser + starter, "started suspended by hijacktest.exe" |
| x64, Edge 158 | started hidden (`SW_HIDE`), resumed, then injected | instant freeze of 5 processes incl. the starter, "started hidden by hijacktest.exe" |
| x64, Edge 158 | injected into the Edge the person is using | critical "Something inside your Edge read a bait: its internet is cut"; left running; every Edge window's internet cut |
| Arm, Chrome / Edge / Brave | created suspended | instant freeze with the starter (187 ms) |
| Arm, Brave | started hidden | instant freeze with the starter (125 ms) |
| Arm, Chrome / Edge / Brave | injected into the window the person is using | critical, "it has a window on your screen", left running, its internet cut (main: the injector kept running) |
| Arm, Chrome / Edge / Brave, **this branch** | the same, the injector waiting for its code's data (as a real one does) | critical, left running, internet cut, **and `hijacktest.exe` frozen and cut off**: "holds a handle that can write into this Chrome's memory and start threads in it, so it's what put its code there". `aba kill` ended only the injector (Chrome kept its 8 processes, still cut off, alert still open); `aba resume` gave Chrome its internet back |

A first version that used `LoadLibraryW(<database>)` as the remote call raised
nothing: that open asks to *execute* the file, not read it, and isn't a read of
the bait. No stealer reads a database that way; noted so nobody repeats it.

## The browser you're using: stopping what put the code there

On `main`, the browser you're using is left running with its internet cut,
and that's all. But code put into a running browser doesn't upload from the
browser: it hands what it reads back to the program that put it there (a
pipe), and that program sends it on. Cutting the browser's internet doesn't
stop that program, and nothing else was looking for it.

What the lab showed: while ABA decides, the injector still holds the process
handle it injected with (full access) and waits for its data. Nothing else
outside Windows' core processes and the browser's own processes holds a
handle to a browser that can write into its memory or start a thread in it.
Measured with three browsers open: only System, `csrss`, `lsass`, two
`svchost` (all session 0 or protected) and the browser itself.

So on this branch, when the browser you're using opens its fake profile, ABA
first cuts the browser's internet, then reads the system handle table once
(`procinfo.HandleHolders`, the same list the autopsy already reads). It looks
for processes holding a handle to the process that opened the profile, or to
the browser's main process, that can write into its memory, map a section
into it or change its memory (`PROCESS_VM_OPERATION`), or start a thread in
it.

- **Left out:** the browser instance's own processes; ABA; what ABA never
  touches (Windows' core processes); Windows' own and signed programs
  outside a person's session (services hold such handles to every process).
  A process is one of the browser's own only if it runs the browser's
  program and so does every process between it and the browser's main
  process (renderers, the GPU and network processes, the crash handler),
  judged by parents and creation times as they are now.
  - What the browser starts that isn't the browser is judged like any
    program. A stealer you opened from the download bar has the browser as
    its parent, and it's frozen like any other injector.
  - **Limit, parent spoofing:** a process can name another as its parent
    (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`, which only needs
    `PROCESS_CREATE_PROCESS` on the browser). A copy of the browser's
    program that names the browser as its parent is taken for one of the
    browser's own, and isn't frozen. ABA can't tell it apart cheaply. The
    obvious check, "the browser holds a handle to every process it
    started", is false for the browser's own crash handler. Tried in the
    lab, it froze the person's crash handler. The copy's code is still cut
    off with the browser.
- **A second copy of the browser is an injector.** A stealer can start its
  own copy of the genuine browser file (suspended, as ChromElevator does),
  run its code in it, and use that copy to write into the browser you're
  using. That copy isn't part of your browser, and nothing makes a browser
  open another copy of itself with such rights. It's frozen with whatever
  started it (unless that's one of Windows', ABA, or trusted), and the
  starter's file is cut off if it's unsigned in your folders. The browser's
  own file is never cut off for it.
- **Outside your session:** a holder that ABA would stop for reading a bait
  (a stealer made into a SYSTEM scheduled task, an unsigned program in
  ProgramData) is frozen as well. Anything else outside your session is
  named, unless it's Windows' own or signed. Windows' own signed tools from
  System32 (PowerShell, cmd) running outside your session are named, not
  frozen: that's how a PC's management software (Intune, SCCM, an RMM agent)
  runs them, and they can hold such handles for their own reasons.
- **Frozen:** a holder ABA's trust rules would stop for reading a bait
  (unsigned in your folders, a script host), elevated or not (stealers
  elevate, so the instant path judges admins too). It's frozen with what it
  started, but **the browser is always spared**, even when that program
  started it. A launcher keeps a full handle to what it starts, so a stealer
  that starts the visible browser and then injects into it has the browser in
  its process tree. Its creation time is checked first, so a reused PID isn't
  frozen. One already frozen for another alert isn't frozen twice; it's
  named with that alert.
- **Cut off:** its file loses its internet only when it's unsigned in your
  folders. A frozen `cmd.exe` or PowerShell, or anything signed, never loses
  its internet for everyone because of one process; it's frozen, and kill
  ends it. Each extra cut gets its own line in the alert ("Also cut the
  internet of …").
- **Only named, neutrally:** a signed holder ("also has access to this
  Chrome: X, signed by Y (usually normal: left alone)"), and anything at all
  in Alert only.
- **Autopsy:** the frozen program gets one, the browser never does. It covers
  where it was sending, what it staged, and its memory (webhooks, bot
  tokens). What its code read inside the browser can't be told from the
  browser's own reads, so that browser's data is "can't tell", and so is
  "did anything leave": the code could have sent through the browser before
  its internet was cut.

- **A browser a script started** (a `.bat`, PowerShell) counts as started
  by a program ABA wouldn't trust, under the rule `main` already had. When it
  opens its fake profile, it's frozen whole with the script, like a stealer's
  copy, even if its window is on screen (lab: "a Chrome started by cmd.exe",
  frozen in 130 ms). That rule isn't new here; it stays until the owner
  decides, since a stealer can start a visible browser from a script just as
  easily. When such a browser had a window on screen, the alert, the app and
  the popup say so plainly: "Your Chrome window froze because
  open-browser.bat in your Downloads folder started it, and then it opened
  ABA's fake profile. Resume gives it back." The app says it, and the
  "kept running, cut off / froze the program that put its code in / also
  has access, usually normal" lines, in all five of its languages (the
  popup and the CLI are English).

What the person sees:

- The popup: "ABA froze X: it holds a way into Chrome's memory, so it's the
  program that put its code there. Kill it? Yes = Kill it (recommended), then
  close Chrome and open it again; No = unfreeze it and give Chrome its
  internet back".
- `aba kill` saves the evidence, then ends only that program. Chrome keeps
  running, and the alert stays open while Chrome is cut off so its internet
  can be given back later. Then `aba resume` gives only Chrome its internet
  back: the killed program's file stays cut off, as for any program you
  killed.
- `aba resume` before a kill lets it go and gives Chrome its internet back.

Found and fixed on the way:

- `aba kill` ran the CLI's evidence-saving autopsy of the alert's program,
  which is the browser here. That autopsy checksums baits to recognise staged
  copies, and from the CLI that read raised a critical alert against ABA's own
  `aba.exe` (alert 6499 in the Arm run). Now the CLI's autopsy of such an
  alert is about the frozen injector.
- An autopsy run by the CLI (the fallback when the service didn't run one)
  never opens a bait: it doesn't checksum baits, and a staged file that is a
  hard link to a bait (same size, same file identity, checked without
  reading) is left out before anything opens it.

### Best effort: what it can't see

- **An injector that already closed its handle**, or exited. Its code in the
  browser is then cut off with the browser, and nothing outside is frozen.
- **Handles to the browser's threads only.** Hijacking a thread
  (`SetThreadContext`) or queueing an APC needs only a thread handle, and
  those aren't checked: every browser has dozens of threads, each its own
  object.
- **A handle duplicated into an innocent signed process.** That process is
  only named. (One duplicated into a second copy of the browser is caught:
  see above.)
- **Remote debugging.** A browser driven through its debugging port isn't
  injected into; Chrome 136+ refuses that on your real profile anyway.
- **Taking the injected code out of the browser.** Close it and open it
  again.

### Abuse

Something already running as you can make this trap fire: inject into your
browser, or start `chrome.exe` with a bait path. It can also put a handle to
the browser into another program of yours. The worst it gets out of that:

- **Freezing that program** (the browser is never frozen), which it could do
  anyway as you.
- **Cutting the internet of that program's file**, but only if the file is
  unsigned and in your folders. ABA's own programs, Windows' tools (`cmd`,
  PowerShell, `ssh`, `wsl`) and anything signed can't be cut off this way.

### Re-test after the review (Arm lab, branch build twb3/twb4, Chrome 158)

| case | result |
|---|---|
| ChromElevator on Chrome | instant freeze 182 ms of that Chrome copy, the tool and `cmd`; kill ended all four |
| elevated injector that **started Chrome itself** (Chrome in its tree, kept elevated with `--do-not-de-elevate`) | the person's-browser path; the injector frozen, **Chrome not frozen** (9 processes, no suspended threads), its internet cut; the injector's file cut off with its own action line |
| elevated injector into the Chrome the person started | the injector frozen, Chrome left running and cut off |
| `aba kill` on that alert | killed only `hijacktest.exe`; Chrome kept its 8 processes, alert still open ("Chrome's internet stays cut until you give it back") |
| `aba resume` after the kill | Chrome's internet back; `hijacktest.exe` still cut off |
| autopsy | of the injector, evidence saved; answer "can't tell… treat what's saved in that Chrome as taken", sent: "can't tell" |
| `.bat` started Chrome, then an injector | whole Chrome frozen with the `cmd.exe` that started it (the existing starter rule, above) |

Without `--do-not-de-elevate`, Chrome started by an elevated program
relaunches itself un-elevated and the launcher's handle points at a process
that has exited: nothing to inject into, no alert (correct).

## VirusTotal

x64 `aba.exe` built like a release (`-trimpath`, Windows resources, `-s -w`),
2026-11-30:

| build | result |
|---|---|
| `main` ea78d85, v0.10.3 | 0/68 |
| this branch, v0.10.3 | 1/68: Microsoft `Trojan:Win32/Wacatac.B!ml` |
| this branch, v0.10.3-rc1 | 1/66: the same |
| this branch, v0.10.3-rc2 | **0/66** |

The same code is clean or flagged depending on the version string alone.
That is the byte-level noise of Microsoft's ML verdict found in the av-fp-3
check (it flipped on about 5 of 14 builds of `main`), not this change. Plan as
before: submit the release build to Microsoft on release day.

## Normal use: no false alarms

One normal-use case is handled separately: Chrome reads its profiles once
right after an update, the fake one included, when its update snapshot runs
(issue #81). See [browser-update-snapshot.md](browser-update-snapshot.md).

A 4-hour scripted session on a fresh clone of the clean Edge lab (Windows 11
Arm, real internet through NAT, no test tools on it), running this branch's
ABA (v0.10.3-dev.twb2, Balanced) over the real CI Setup. Browsers came from
their official installers: Chrome 158.0.8127.89, Edge 158.0.4370.45, Brave
1.100.59, Firefox 161. Fake profiles were planted in Chrome (`Profile 29`),
Edge (`Profile 16`) and Brave (`Profile 13`).

The driver (`fp/guest/fpdrive.ps1`) ran in the person's desktop session, not
elevated. It started browsers with plain URLs (no automation switches) and
closed them with their close buttons. Five full cycles, 1,274 actions, each
cycle doing all of this:

- news, reference, shopping, video and sign-in pages (Google, Microsoft,
  GitHub, PayPal, Gmail) in Edge, Chrome, Brave and Firefox;
- each browser's settings, password manager (`settings/passwords`,
  `password-manager`), profile manager, profile picker, `version`,
  `extensions`, `history`, `downloads`, `policy`, `sync-internals`,
  `profile-internals` and "About" (update check) pages;
- **new profiles added** the way people add them (`Profile 1`–`3` in all three
  Chromium browsers), and plain restarts that went through session restore and
  the profile picker;
- a video playing through 12 idle minutes, then 6 minutes with every window
  closed (Edge startup boost and Chrome's background mode, both on by policy);
- **enterprise policies**: force-installed extensions (uBlock Origin Lite and
  Bitwarden, a password manager: installed in Chrome and Brave; Edge kept its
  built-in ones), homepage, password manager on, background mode;
- halfway, **each browser's own updater** asked to check now (Edge Update,
  Google Updater, Brave Update).

| what | result |
|---|---|
| a genuine browser opening its fake profile | **0** |
| any ABA alert about a browser's fake profile | **0** |
| other alerts | 11 × info "msedge.exe read a bait (looks legitimate)", noted quietly: Edge's own Desktop-shortcut scan reading the Desktop password list about 60 s after each Edge start (known since issue #35; unrelated to this trap) |
| fake profiles at the end | still there and untouched next to the new `Profile 1`–`3` |
| inject-capable handles to browsers (logged every minute, 245 rounds) | Windows' own (System, `csrss`, `lsass`, `svchost`), each browser's own processes, Firefox's `crashhelper.exe` (signed, Program Files: never stopped), and the driver's own `powershell.exe`, which keeps the handle of every browser it started. That last one would be stopped only if that browser opened its fake profile, which never happened. It matches the rule `main` already has: a browser started by a program ABA would stop is no longer "the browser you're using" |

Not covered: browser sync and import (they need real accounts), and a
browser upgrading to a new major version mid-session (the updaters found
nothing newer). Sync and import only work on the profiles a browser lists as
its own, and `Local State` never lists the fake profile.

## Decision

**GO**, and it was already on by default (built in #34, in the current release,
v0.10.2). Real ABE-bypass code inside the genuine browser is caught every time
(9/9 ChromElevator runs on Arm, the x64 Edge run, and every way in tested with
the lab injector), it is frozen inside the open (132–235 ms), and four hours
of normal use raised nothing. This branch adds stopping the injector behind
the browser you're using, and two fixes found on the way. Recommended: keep
it on by default; there is nothing to switch.

UX, decided: a browser that isn't the one you're using (suspended, hidden, no
window, started by an untrusted program) is frozen whole. It has no tabs of
yours. The one you're using keeps running with its internet cut, and the
program that put its code in is frozen. Freezing a visible browser would lose
your tabs and unsaved work for no gain: the stolen data leaves through the
injector, which is now stopped, or through the browser, which is cut off.
