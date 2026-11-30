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
reads the system handle table (`procinfo.HandleHolders`, the same list the
autopsy already reads) for processes holding such a handle to the process
that opened the profile or to the browser's main process. It leaves out the
browser's own processes, ABA, what ABA never touches, and anything outside a
person's session. A holder ABA's trust rules would stop for reading a bait
(unsigned in your folders, a script host) is frozen with its children and
cut off, as part of the alert. A signed one is only named. Nothing is done in
Alert only.

- The popup: "ABA froze X: it holds a way into Chrome's memory, so it's the
  program that put its code there. Kill it? Yes = Kill it (recommended), then
  close Chrome and open it again; No = unfreeze it and give Chrome its
  internet back".
- `aba kill` ends only that program. The alert stays open while the browser
  is still cut off, so its internet can be given back later.
- `aba resume` lets it go and gives the browser its internet back.

Found and fixed on the way: `aba kill` ran the CLI's evidence-saving autopsy
for this alert, whose program is the browser. That autopsy checksums baits to
recognise staged copies, and from the CLI that read raised a critical alert
against ABA's own `aba.exe` (alert 6499 in the Arm run). Now the CLI doesn't
run an autopsy for the browser you're using, and an autopsy run by the CLI
(the fallback when the service didn't run one) never opens a bait.

What it still can't do: take the injected code out of the browser (close and
reopen it), or stop an injector that has already exited (its code inside the
browser is then cut off with the browser).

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
