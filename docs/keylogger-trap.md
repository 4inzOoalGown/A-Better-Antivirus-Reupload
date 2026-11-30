# Keylogger trap: NO-GO

Roadmap item 5: catch programs that listen to the keyboard (global keyboard
hooks, raw input, `GetAsyncKeyState` polling) using Windows' own Win32k event
tracing (events 1001/1002/1003), judged with ABA's trust rules, with no fake
typing at first. The owner's bar: "only if it works really well". So: real
keyloggers caught reliably, **and** no alerts at default settings in normal use
with the common legitimate hook users (AutoHotkey, PowerToys, Discord
push-to-talk, OBS hotkeys, games, accessibility tools, IMEs).

**Decision: NO-GO.** Nothing was built into ABA. The lab kit is kept in
`~/aba-vm-lab/traps-wave-b/keylog/` in case the question comes back.

## The signals

Provider `Microsoft-Windows-Win32k` `{8c416c79-d49b-4f01-a467-e56d3aa8234c}`,
keywords `0x1400`, level 4 (the mask public detections use). An ordinary
admin real-time session (`logman`) gets them; no protected-process status is
needed.

| event | API | fields that matter |
|---|---|---|
| 1001 | `RegisterRawInputDevices` | `UsagePage=1 Usage=6` (keyboard), `Flags=256` (`RIDEV_INPUTSINK`: input even when not in front) |
| 1002 | `SetWindowsHookEx` | `FilterType=13` (`WH_KEYBOARD_LL`, the global keyboard hook) |
| 1003 | `GetAsyncKeyState` | `BackgroundCallCount`, `MsSinceLastKeyEvent` (polling from the background) |

## Lab (Arm lab, Windows 11 26100, ABA main ea78d85 installed)

Everything ran as the desktop user. Fake text was typed into Notepad with
`WScript.Shell.SendKeys` while the event trace was on. Evidence:
`~/aba-vm-lab/traps-wave-b/arm/a1/kl.txt` and `arm/a1/kb/events.csv`.

### Public keyloggers

| keylogger (public source) | technique seen | events | ABA's trust rules on it |
|---|---|---|---|
| gologger (vgo0/gologger, Go) | global keyboard hook | 1002 type 13 | critical (unsigned, Downloads) |
| SharpLogger (djhohnstein/SharpLogger, C#) | global keyboard hook | 1002 type 13 | critical |
| go-keylogger (kindlyfire/go-keylogger, Go) | polling | 1003 ×400, background calls up to 2,198,802 | critical |
| Keylogger.ps1 (securethelogs) | polling, wrote the keys to `C:\temp\keylogger.txt` | 1003 (with DucKey: ×301, up to 126,001) | critical (`powershell.exe`) |
| DucKey-Logger `p.ps1` (PrettyBoyCosmo) | polling, mails the log | 1003 | critical |

LimeLogger and KeystrokeAPI (both global-hook C# loggers) didn't compile with
the C# 5 compiler that ships with Windows. They use the same API call as
SharpLogger. A raw-input stand-in I wrote didn't register (no 1001), so raw
input was only seen from legitimate software (below).

So every working keylogger produced its signal.

### Legitimate software, same session

| program | events | ABA's trust rules on it |
|---|---|---|
| **AutoHotkey v2.0.33** (official setup, Program Files) running a two-line hotkey script from the Desktop | 1002 type 13 (+ mouse hook) | **critical** ("unsigned scripting runtime autohotkey64.exe") |
| **PowerToys 0.102** (official per-user setup, `AppData\Local\PowerToys`, Microsoft-signed): `PowerToys.exe`, FancyZones, Shortcut Guide | 1002 type 13, **1001 keyboard with `RIDEV_INPUTSINK`**, 1003 ×223 (background calls: 2) | **warn** ("signed program running from a user-writable folder") |
| PowerToys Command Palette (Store package) | 1002 type 13, 1003 ×223 (background calls: 2) | info |
| OBS Studio 33 (no hotkeys set) | none | info |
| Discord (offline, not signed in, so no push-to-talk) | message hook only (not type 13) | warn |
| Windows Terminal, Notepad, conhost | message hooks (types 4, −1), not keyboard | info / warn |

## Why NO-GO

1. **The hook and raw-input signals are the same for a hotkey tool and a
   keylogger.** AutoHotkey and PowerToys install exactly the hook gologger and
   SharpLogger install, and PowerToys is the only program that used the
   keyboard raw-input sink at all. With ABA's trust rules at default, a
   two-line AutoHotkey script on the Desktop is **critical** (a scripting
   runtime is judged by its script, and scripts on the Desktop are what
   stealers look like). PowerToys, installed the normal way, is a **warning**.
   That's two false alarms on ordinary PCs before games, macro tools, game
   overlays or a compiled AutoHotkey script (an unsigned exe in your folders)
   even come into it.
2. **Making those quiet loses the catches.** Excluding signed programs and
   scripting runtimes lets every AutoHotkey or Python keylogger and every
   signed one through. A polling-only rule does separate cleanly: background
   calls in the hundreds of thousands to millions for the keyloggers, 2 for
   PowerToys. But it misses the global-hook technique the commodity
   keyloggers use (Agent Tesla, Snake, LimeLogger, SharpLogger).
3. **It isn't a trap, and Defender does it.** Without fake typing, this is
   behaviour monitoring of an API. Microsoft Defender for Endpoint already
   records `GetAsyncKeyState` use (`DeviceEvents` action type
   `GetAsyncKeyStateApiCall`, used by public hunting queries, which themselves
   have to exclude Adobe Acrobat, QuickTime and MAXON). Elastic and Palo Alto
   ship the same rules. The owner's rule is that ABA builds traps and
   deception, not what Defender already does
   (no-overlap-with-defender).

## If it comes back

The only version that would be a trap is the one left out on purpose: fake
typing. That means typing a canary credential into a hidden decoy window, so a
keylogger records it and its use later gives the keylogger away. It has
problems of its own. Injected keystrokes carry `LLKHF_INJECTED`, which a
keylogger can filter out. Detection would come only after the stolen canary
is used. And ABA's canary tokens already cover "your stolen data was used".
Not recommended now.

The lab kit (`kb.ps1` = the event trace + per-program summary, `kl.ps1` = the
whole run, `kbclass` = ABA's verdict for running processes) is in
`~/aba-vm-lab/traps-wave-b/keylog/`. The keylogger builds are quarantined in
`~/aba-vm-lab/traps-wave-b/quarantine/` (password `infected`).
