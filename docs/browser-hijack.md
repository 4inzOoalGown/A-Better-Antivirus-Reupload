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
| the browser window you're using (a window on screen, or visibility unknown, started normally) | **critical, kept running**: every window of that browser loses its internet until you say so (popup: Yes gives it back). Freezing it would lose your tabs and unsaved work, and it isn't where a stealer keeps what it took |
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

A first version that used `LoadLibraryW(<database>)` as the remote call raised
nothing: that open asks to *execute* the file, not read it, and isn't a read of
the bait. No stealer reads a database that way; noted so nobody repeats it.

## Normal use: no false alarms

<!-- filled in from the long session -->

## Decision

<!-- GO / NO-GO with reasons -->
