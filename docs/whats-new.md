# "What's new" in the ABA app

The first time the desktop app opens after an update, a short card shows what the update brought, one step per
item, then "done". Each item is shown once per PC. A first install never gets it (the welcome tour shows the app as
it is), and it never comes up together with the tour or over a catch.

## How it works

- **Items** are data in `internal/whatsnew/whatsnew.go` (`Items`). Each has an `ID` (forever: never rename or reuse
  one), `Since` (the first version that has it, `vX.Y.Z`), its words (`Kicker`, `Title`, `Text`, optional `Note`),
  a 3D icon and color the page knows, and optionally:
  - `Points`: a quick look around (places in the app);
  - `Action`: something to turn on, as one of the app's existing `Act` kinds with a fixed argument (for example
    `netshield-list` / `on`), run for each ticked choice when "Turn on" is clicked. It goes through the app's
    ordinary `Act`, which checks it like any other click. "Not now" turns nothing on;
  - `Open` (instead of an `Action`): a place in the app (`settings` / `undo`) its one button goes to, for something
    each person should decide about themselves. Ransomware undo's item is one: it uses disk space, so the card only
    says it exists and opens Settings › Undo; nothing turns on from the card;
  - `When`: a condition (`WhenNetShieldOff`: NetShield works here and is off; `WhenUndoOff`: undo works here and is
    off). An item whose condition doesn't hold
    counts as seen without being shown, so it doesn't pop up later.
- **What a PC has seen** is `whats-new.json` in ABA's admin-only data folder (`paths.WhatsNewFile`): written
  0600 through a temp file and a rename, at most 16 KB, a link in its place is never read or written through, and
  unknown IDs are ignored. A missing file means an install from before the card existed: everything is new. A file
  that can't be read counts as everything seen.
- **A first install** (`aba install`, ABA-Setup.exe) writes the file with `base` = its version and every item seen.
  Items with `Since` up to `base` are never new to that PC. Finishing or skipping the welcome tour marks every item
  seen as well.
- **The app** gets the card's items in `Info().whatsNew` (`whatsnew.Card`: on Windows the elevated app reads them
  itself; on macOS and Linux ABA's service answers for it, `apphelp` `info` / `whats-new-seen`) and the page
  (`js/screens/whatsnew.js`) shows the card in each system's words; `WhatsNewSeen(ids)` remembers what it showed.
- A first install from a pre-release keeps its exact version as `base` (`v0.11.0-rc1` comes before `v0.11.0`), so an
  item added to the release after that pre-release is still news to it.

## Adding an item for a release

1. Append an `Item` to `Items` with a new `ID` and `Since` set to the release's version.
2. If it offers to turn something on, use an `Act` kind the app already has, and a `When` condition if it only
   makes sense on some PCs (add the condition to `Facts`/`applies`, with a test).
3. `go test ./internal/whatsnew -update` rewrites the page's fixture (`internal/appapi/testdata/whatsnew.json`);
   the Playwright tests in `cmd/aba-app/uitest/whatsnew.test.mjs` show the card from it.

## The notification after an update that brought the app

An update that brings the app to a computer that didn't have it (from the terminal-only v0.10.x: the new service
fetches the app, `update.KeepApp`; or the app came with the update) sets `AppNews: "owed"` in ABA's state. An update by
hand from v0.10.x runs the old version's code, so the new service also owes it at its first start when the install has
no first-install mark in `whats-new.json`, nothing was said yet and the app is still to come; it refreshes ABA's
entries (Installed apps, Start menu, the notifications' name) once per version too. The service shows one
notification, "ABA has an app now", once the app can run and someone is signed in (one check at a time), then marks
it `"sent"`. Running an install by hand, leaving the app out (`aba-app.off`) or two weeks without the app being able
to run drop it (`"dropped"`). Only updates owe it, never a first install. Each system says where the app is: the
Start menu, Applications/Launchpad/Spotlight, or the desktop's applications. Clicking it opens nothing: the app runs as administrator, and only a catch
opens it by itself; the notification says to open it from the Start menu, where Windows asks first.

ABA's notifications show "ABA" and its gem as who they're from: the install registers the app ID
`ABA.ABetterAntivirus` under `HKLM\SOFTWARE\Classes\AppUserModelId` (`DisplayName`, `IconUri` = `aba-icon.png` in the
program folder). Until an install or update has registered it, notifications fall back to PowerShell's app ID.
