# ABA-Setup.exe

The click-through installer: download one file, double-click, Install, Finish. It asks nothing.

Its pages: welcome (with a "What Setup changes on your PC" link; Smart App Control and S mode are checked before
it shows), the install's progress, and the last page, whose "Open ABA" box is ticked on a first install. The app's
welcome tour then shows ABA, offers what Setup left off (phone alerts, the clipboard bait, the miner trap,
NetShield, with the recommended ones already chosen) and ends with the safe test. Skipped, the extras stay off and
the app's Home says "Finish setting up" until the tour is gone through.

It is a front end for ABA's own installer, not a second one. It carries the x64 and the Arm64 `aba.exe` (and
the same two builds of the ABA app, `aba-app.exe`) and runs

```
aba.exe install --yes --keep-settings --preset balanced --learning 0 [--auto-update=...] [--ntfy-topic ...] [--clippers=...] [--miners=...] [--netshield=...]
```

from the copy for this PC. ABA does the rest itself, exactly as it does when installed from PowerShell or by
hand: it copies itself to `C:\Program Files\File Access Monitor`, creates the service, plants the baits, and
adds its own entry to Windows' "Installed apps" list. On a first install it also leaves the app what the tour is
to ask (`welcome-tour.json` in ABA's admin-only data folder, package `internal/tour`): everything no option decided. It also puts the app that Setup unpacked next to it
(`aba-app.exe`) into the program folder, and the Start menu gets one entry, "ABA", which opens the app (without the
app: "A Better Antivirus" and "ABA reports" instead). `aba uninstall`
takes all of it away again, and the app's WebView2 profile (`%LocalAppData%\ABA\webview`) too. So Setup puts
no files on the PC and registers no uninstaller of its own.

The one thing Setup does itself: when this PC has no machine-wide Microsoft Edge WebView2 runtime (the app's
window needs it; a runtime installed for one person doesn't count, the app only uses the one in Program Files),
it downloads Microsoft's Evergreen bootstrapper from `go.microsoft.com` and runs it (the welcome page says so;
`/WEBVIEW2=0` doesn't). Without WebView2 ABA protects the PC the same; what it catches shows in a small window
instead of the app, the extras stay off (`aba configure` turns them on), and the last page offers the safe test in a
terminal window instead of opening the app.

| File | What it is |
|---|---|
| `aba.iss` | The Inno Setup script: pages, wording, and the call to `aba.exe install`. |
| `art/` | Setup's pictures and icon (the ABA app's dark look), and how they're rendered. See `art/README.md`. |
| `build/` | `go run ./installer/build`: compiles `aba.iss`. GoReleaser calls it once per built `aba.exe` and `aba-app.exe` (`-app`). |
| `get-inno.ps1` | Fetches the Inno Setup compiler (one fixed version, SHA-256 checked, no admin rights). |
| `verify.ps1` | Checks a GoReleaser `dist\` folder: the installer is in `SHA256SUMS.txt` and holds the published `aba.exe` files. |
| `test.ps1` | Installs, checks and uninstalls for real. **CI runners only.** |

## What Setup does when ABA is already there

| On the PC | Setup |
|---|---|
| No ABA | Installs, then opens the app (its welcome tour). |
| An older version | Updates it. Every setting is kept, and the app's welcome tour doesn't come back. |
| The same version | Repairs it (program files, service, Windows setting, baits). Every setting is kept. |
| A newer version | Says so and stops. Nothing is changed. |
| A version it can't compare (a development build) | Asks whether to replace it. A silent install stops instead. |

"Already there" means ABA's settings file exists, the same test ABA uses. Settings can't be reset even if that
check were wrong: `--keep-settings` is always passed, and ABA itself then keeps what it has.

## Silent installs

```
ABA-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

installs exactly what a double-click installs (recommended baits, Balanced response, automatic updates on; phone
alerts, the two traps and NetShield off unless asked for), and opens nothing. Options (all optional; they work the
same on a double-click):

| Option | Meaning |
|---|---|
| `/NTFYTOPIC=my-topic` | Send phone alerts to this [ntfy](https://ntfy.sh) topic. Letters, digits, `-` and `_`. |
| `/USER=alex` | Protect this account (`PC\alex` works too). Without it: the person signed in where Setup runs, or, when ABA is set up already, whom it protects. |
| `/AUTOUPDATE=0` | Don't update automatically (`1` does, and so does leaving it out). |
| `/CLIPPERS=1` | Detect clippers with the clipboard bait (`0` or not given: off). |
| `/WEBVIEW2=0` | Don't download Microsoft Edge WebView2 for the app if it's missing (`1`, the default, does). |
| `/MINERS=1` | Detect hidden crypto miners with the miner trap (`0` or not given: off). |
| `/UNDO=1` | Ransomware undo: keep shadow copies of the disk to restore files after a catch (`0` or not given: off). |
| `/NETSHIELD=malware,ads` | Block sites with NetShield: lists separated by commas (`malware`, `ads`, `telemetry`, `adult`, `gambling`, `social`, `piracy`, `bypass`), or `default`, `all`, `off` (not given: off). |
| `/PRESET=alert\|balanced\|strict` | What happens when something takes a bait. Default `balanced`. |
| `/LEARNING=3` | Days of learning mode. Only changes something with `strict`. Default `0`. |
| `/CANARYEMAIL=me@example.com` | Create canary tokens that email this address. |
| `/BAITS=id,id` | Plant these baits instead of the recommended set (`aba bait catalog` lists them). |
| `/LOG=setup.log` | Inno Setup's log, including every line ABA printed. Keep it private: it records Setup's command line, so it holds the ntfy topic if you passed one, and it names your user folder. Without `/LOG` nothing is written. |

These only count on a first install. If ABA is already set up, its settings are kept and the options are ignored.

What an option decides isn't asked again in the app's welcome tour (`/NTFYTOPIC` the phone step, `/CLIPPERS` and
`/MINERS` the traps, `/UNDO` ransomware undo, `/NETSHIELD` NetShield, `/AUTOUPDATE` updates; `0` counts as decided too). The tour comes up
once, the first time an administrator opens the app, for whatever is left; with all five given it doesn't come up at
all. (Installs from before Setup stopped asking have nothing left: no tour, no "Finish setting up".)

Exit codes: `0` ABA is installed and running. `7` one of ABA's install steps failed (the log names it). `1`
Setup stopped before changing anything: a newer version is installed, or an option couldn't be used. Other
codes are [Inno Setup's](https://jrsoftware.org/ishelp/topic_setupexitcodes.htm).

To uninstall without questions: `aba uninstall --yes` (that is also the entry's `QuietUninstallString`).

## Building

A release builds it: GoReleaser's build hook (`.goreleaser.yaml`) gives each finished `aba.exe` to
`installer/build`, and the second one to arrive compiles `dist\installer\ABA-Setup.exe`. The checksum list is
written after that, so the installer's hash is in the signed `SHA256SUMS.txt`.

Locally, the same thing without signing or publishing:

```powershell
$env:ISCC = ./installer/get-inno.ps1      # once; unpacks Inno Setup into your temp folder
goreleaser release --snapshot --clean --skip=sign
./installer/verify.ps1
```

**Don't run the result on your own PC unless you mean to install ABA.** To look at the pages, build the
look-only version instead. It has no `aba.exe` inside, needs no administrator rights and can't install
anything; it plays back sample output where the real one runs ABA:

```powershell
go run ./installer/build -preview
dist\installer\ABA-Setup-preview.exe                         # a first install
dist\installer\ABA-Setup-preview.exe /PREVIEWSTATE=upgrade   # or repair, newer, unknown
dist\installer\ABA-Setup-preview.exe /PREVIEWRESULT=fail     # or warn
dist\installer\ABA-Setup-preview.exe /PREVIEWWEBVIEW2=missing  # WebView2 missing: the welcome page says it's fetched
```

## Changing things

- **The look** (always dark, ABA's colors, the pictures) is the `[Setup]` section of `aba.iss` plus `art/`.
  Setup turns its own colors off in a Windows high-contrast theme, and the green headline follows.
- **Wording** is in `aba.iss`. Same rules as everywhere (CONTRIBUTING.md): plain words, short sentences, say
  what happened and what to do next. The "What Setup changes on your PC" window mirrors the README's table of
  the same name: change them together.
- **Setup asks nothing**, on purpose: a new setting goes into the app's welcome
  tour (`cmd/aba-app/frontend/js/screens/welcome.js`, item in `internal/tour`) and, for IT, a flag on `aba install`
  that Setup passes on from its command line.
- **Anything that reaches `aba.exe`'s command line** must go through `OnlyChars` in `aba.iss`, so that nothing
  typed into Setup or passed to it can add an option.
- **The name in Installed apps and the Start menu** is `install.AppName` in the Go code, not here.
- **A newer Inno Setup:** change the version, URL and SHA-256 at the top of `get-inno.ps1`, in one commit.
