# ABA on a computer with several accounts

Status: design (2026-11-29); the owner approved all of Part 4's recommendations
(2026-11-29). **Stage 1 is built** (branch `multiuser-stage1`): problems 1 and 2
of Part 1 are fixed (see "Stage 1, as built" at the end), plus the "ABA isn't
running" warning, the Smart App Control / S mode messages and the quiet
re-plant of a bait its own person deleted (docs/edge-cases.md D01, D03, B01/B02).
Part 1 below still describes `main` before stage 1.

The rest was meant to be built after the `prerelease-fixes`, `netshield`,
`owner-fixes-1` and `unix-hardening` branches have merged, because they change
the same files (`internal/config`, `internal/install`, `internal/baits`,
`internal/service`).

Part 1 describes how ABA behaves today on a PC with more than one account.
Everything in it comes from reading the code on `main` at `dd40520`, with file
references. Part 2 is the design I recommend. Part 3 is the
migration from today's one-person config. Part 4 lists the questions only
the owner can answer, each with my recommendation.

---

## Part 1: how it works today

### One protected person, picked at install time

ABA protects exactly **one account**, `config.Config.User`
(`internal/config/config.go`, `UserInfo`). Every bait, the flight recorder,
the autopsy's staged-file search, `aba doctor` and the uninstaller work only
on that person's folders.

The person is chosen by `install.CurrentUser()`:

| OS | Who gets protected | Code |
|---|---|---|
| Windows | The account the **elevated** installer runs as (`GetCurrentProcessToken().GetTokenUser()`), with its folders from `KnownFolderPath` | `internal/install/install_windows.go:25`, `internal/winsec/winsec_windows.go:237` |
| macOS | `ABA_USER`, else `SUDO_UID`, else the person at the screen (`/dev/console` owner) | `internal/install/install_darwin.go:28` |
| Linux | `ABA_USER`, else `SUDO_UID` / `PKEXEC_UID`, else `/proc/self/loginuid` | `internal/install/install_linux.go:28` |

What goes wrong today:

1. **Over-the-shoulder UAC protects the wrong person (Windows).** A standard
   user (for example a child's account) runs ABA-Setup.exe. Windows asks for
   an administrator's password, and Setup then runs *as that administrator*.
   `CurrentUser()` reads the elevated token, so the baits go into the
   **administrator's** profile, and the person actually using the PC (the one
   most likely to download a "free game cheat") gets nothing. Setup's summary
   does say "protecting <name>", but nobody reads it. macOS has the same
   problem when a standard user runs `su admin` and then `sudo`: `SUDO_UID` is
   the admin.
2. **Running Setup again from another admin account switches the protected
   person.** `install.Steps` ("Saving your settings",
   `internal/install/install.go:127`) does `cfg.User = u` on every run,
   including `aba install --yes --keep-settings`, which is how ABA-Setup.exe
   upgrades or repairs. If Alex installed ABA and Sam (also an admin) later
   runs a newer ABA-Setup.exe, ABA now protects Sam. Alex's baits stay on
   disk and on record, but:
   - the Windows bait guard (`baits.newFS`, `internal/baits/guard_windows.go`)
     is rooted in **Sam's** profile, so repairing or removing Alex's baits
     fails ("not below a root"). The health check marks them `error` every 5
     minutes;
   - uninstall calls `baits.Remove(bs, cfg.User)` with Sam, so **Alex's baits
     are left behind** after uninstall, still carrying their audit rule;
   - the flight recorder now watches Sam's real browsers, not Alex's.
   The same happens with `aba configure` run from Sam's account.
3. **Every other account has no baits at all.** A stealer running in Sam's
   account steals Sam's real browser passwords and ABA sees nothing. A
   standard account can't even open the protected person's profile
   (`C:\Users\<name>` is only readable by its owner, SYSTEM and
   Administrators), so it never touches Alex's baits either.

### What already covers every account

Some features don't depend on `cfg.User` and already work for everyone:

- **Miner trap** (`internal/minertrap`): machine-wide DNS/NRPT. Any account's
  miner is caught.
- **Network record** (`internal/netrec`): machine-wide ETW. The autopsy filters
  by the caught program's process tree.
- **NetShield** (branch `netshield`): machine-wide DNS.
- **Clipboard bait** (Windows): `service.clipboardBait` starts one SYSTEM
  helper per *active* session (`internal/service/clipboard_windows.go:35`),
  whoever is signed in there. It stops when the session is disconnected and
  starts again when it's active. So it already works per session.
- **The detection pipeline itself**: the Security-log watcher, the instant
  (oplock) guard, the engine and the responses don't care whose files the
  baits are in. They only need a list of bait paths.

### Desktop alerts and the app

- Popups (`aba notify`) and the desktop app go to **every active session**
  (`session.ActiveSessions`, `internal/session/helper_windows.go:13`; used
  by `NotifyDesktop` and `openApp` in `internal/service`).
- On Windows 10/11 (not Server), **only one session is active at a time**.
  With fast user switching the other accounts' sessions are
  *disconnected*. Connecting over RDP to a Pro PC also disconnects the
  person at the screen. So in practice the alert goes to **whoever is at the
  screen**, who may not be the person whose bait was read.
- A disconnected session **never gets the alert later**. The service doesn't
  listen for sign-in, unlock or reconnect events (no `SERVICE_CONTROL_SESSIONCHANGE`
  handling). The alert stays in history and only shows if someone opens the app.
- The app opens **elevated, with no prompt, for any administrator** at an
  active session (`session.LaunchApp` uses the linked token,
  `internal/session/app_windows.go:55`). A standard user gets the locked view.
  If two admins are both active (Windows Server, multi-session Windows, or
  console plus RDP on Server), both get the full app and both can answer.
- The fallback popup (no app installed) gets the whole alert, with file paths
  and program details. A standard user at the screen therefore sees the path
  of the other person's bait and the program that read it.
- The welcome tour is shown once **per machine** (`paths.AppWelcomedFile()`),
  so a second admin never sees it. Since Setup stopped asking questions, the
  tour is also where the machine's optional extras are chosen (what the
  install left: `paths.TourFile()`, per machine as well): whichever admin
  opens the app first chooses them, and Home's "Finish setting up" shows to
  every admin until one goes through the tour.
- macOS: popups go only to the person at the screen (`session_darwin.go`).
  Linux: to every account with a session bus under `/run/user`
  (`session_linux.go`).

### Settings

All of these are **per machine**: response preset, learning mode
(`LearningUntil`), trust rules (`Ignore`), phone alerts (`secrets.json`),
canary tokens, trap switches, the fake persona (`state.Persona`), auto-update.
Bait names (`User.Variant`) belong to the one protected person.

### Uninstall and update

- Uninstall removes the baits on record, using `cfg.User` (see problem 2), and
  the recorder's audit rules. It already deletes the app's WebView2 profile
  from **every** profile on the PC (`install.localAppDataDirs`,
  `internal/install/app_windows.go:253`).
- Auto-update replaces the program files only. It never re-runs
  `CurrentUser()`, so updates don't change who is protected. Only ABA-Setup /
  `aba install` / `aba configure` do.

---

## Part 2: recommended design

### The idea in one paragraph

ABA protects **people**, not "the user". The config holds a list of people
(one per account that signs in on this PC). Each person has their own baits,
with their own file names and fake identity, their own flight-recorder
stores, and their own trust rules. Detection, responses, traps, phone alerts
and updates stay machine-wide. The service finds new accounts by itself and
protects them from their first sign-in. An alert goes to the person it's
about and to every administrator who is signed in, and it is shown again
when they come back if they weren't there.

### 2.1 Which accounts get baits

The list of candidates comes from the machine's profile list (Windows
`HKLM\...\ProfileList`, already read by `sysenv.ProfileDir`), from local
accounts on macOS (`dscl . -list /Users UniqueID`), and from `/etc/passwd`
plus logged-in accounts on Linux.

| Account | Baits? | Why / how |
|---|---|---|
| Local accounts, admin or standard | **Yes** | The main case. Standard accounts are where people download things without thinking. |
| Microsoft accounts and Entra ID (work/school "AzureAD\…", `S-1-12-1-…`) | **Yes** | They are normal local profiles. Only the display name differs. |
| Domain accounts with a **local** profile | **Yes** | Same as local. |
| Accounts created after install | **Yes, automatically** | Planted on their first sign-in (see 2.2). A quiet note in the app: "ABA now also protects Sam". |
| Accounts that never signed in | **Not yet** | They have no profile folder. Planted on first sign-in. |
| Roaming profiles (`CentralProfile` set) | **No by default** | The baits would be copied to the server and to every other PC the person uses, and copying back changes their timestamps. Doctor says "not protected: roaming profile". |
| Mandatory (`.man`) and temporary profiles (`State` has the temp/backup bits, or the key ends in `.bak`) | **No** | Windows throws them away at sign-out, which would mean a "bait disappeared" alert at every sign-out. |
| Guest (built-in Guest, macOS Guest User) | **No** (owner question 6) | The profile is wiped at sign-out. Windows 10/11 has Guest turned off. |
| Service and system accounts (`S-1-5-18/19/20`), `defaultuser0`, `WDAGUtilityAccount`, Windows Sandbox, accounts with no interactive logon | **Never** | Not people. |
| Deleted accounts | **Dropped** | Profile gone from the list: the person is dropped from the config and their records removed (the files went with the profile). If the profile folder is still there (account deleted, folder kept), ABA removes its own files from it, through the same guard, rooted at the recorded folder and only for files ABA made. Alerts about them stay in history. |
| `root` (Linux/macOS) | No (as today) | Out of scope. |

An administrator can switch protection off for any one account (Settings >
People > "Don't protect this account"). That account is then left alone,
including new baits after updates.

### 2.2 Finding accounts and keeping up with them

- **At install**, Setup protects every candidate account that has a profile.
  The "Checking this PC" step says so: "protecting Alex, Sam, Kim".
- **The service watches for sign-ins.** On Windows it accepts
  `SERVICE_ACCEPT_SESSIONCHANGE` and handles `WTS_SESSION_LOGON`,
  `WTS_SESSION_UNLOCK`, `WTS_CONSOLE_CONNECT` and `WTS_REMOTE_CONNECT`. On
  each one it looks up the session's account (`WTSQuerySessionInformation` /
  `WTSQueryUserToken`), and:
  - if the account is new and is a candidate: it resolves that person's
    folders from their token (`SHGetKnownFolderPath` with the user token,
    run on a worker thread, not on the app's STA thread, see
    `app-phase0` notes), adds them to the config and plants their baits;
  - if the account is known: it re-reads their known folders (this catches
    "OneDrive started backing up my Desktop", see edge case W07) and moves
    baits if a folder moved;
  - it shows open alerts that person hasn't seen (2.6).
  On macOS the service already polls the `/dev/console` owner; on Linux it
  watches `/run/user` (logind). They do the same three things.
- **Every 5 minutes** the health check also re-reads the profile list, so a
  profile that appeared or was deleted while the service was off is noticed.
- Planting for a new person runs in the background, never under the state
  lock for long (see `health.go`'s notes on slow locks).

### 2.3 Per-person baits, names and identity

`config.UserInfo` becomes `config.Person`:

```go
type Person struct {
    UserInfo                  // SID, Name, Profile, Desktop, …, Variant, Embedded, Names, DecoyBrowser
    Status   string           // "protected" | "off" (an admin switched it off) | "skipped" (roaming, temp…) | "gone"
    Why      string           // for skipped/off, shown in the app and doctor
    AddedAt  time.Time
    Learning time.Time        // this person's own learning-mode end (2.9)
}
```

- **Which baits**: the bait *choice* stays machine-wide (`cfg.Baits`: "these
  kinds of bait"). Each person gets the ones that fit their account:
  `baits.Plan(person, …)` already decides per `UserInfo` (Sam has a real
  Brave, Alex doesn't: only Alex gets the fake Brave). Custom baits (a path)
  belong to the person whose profile holds the path.
- **Names**: each person gets their **own `Variant`**, so file names differ
  between accounts. A stealer that has seen one account's bait names can't
  use them to recognise the others.
- **Fake identity**: one **persona per person** (`state.People[sid].Persona`),
  so the fake passwords list in Alex's Documents and the one in Sam's don't
  carry the same made-up name and email. Today's persona becomes the first
  person's.
- **Canary tokens**: one set **per person**, made when that person's baits are
  planted, with the account name in the token's memo. When a token fires, the
  email says whose account leaked. With canary tokens switched off, nothing
  changes.
- **State**: `state.Baits` (keyed by bait ID) becomes
  `state.People[sid].Baits`. Everything that walks the baits takes the person
  with it: `Check`, `Repair`, `Remove`, `Retire`, `Blend`, `CleanRecent`,
  `RealStores`, `profilesToMove`, `Installed`, `InstalledMarker`.
- **The engine** keeps one flat index of bait paths. `IsBait(path)` returns
  `(person, baitID)`. Alerts carry the person (`Alert.Person` = SID + name),
  and the alert text names the account when the PC has more than one
  ("…opened the fake passwords file in **Sam**'s Documents").
- **Cost**: the instant guard holds one handle per bait file. That's about 40
  per person, so 5 accounts means about 200 handles. That's fine. The audit
  rules don't cost anything until a bait is read.

### 2.4 The bait guard, rooted per profile

Nothing new is needed. `baits.newFS(u)` already builds the guard from one
person: their SID (the owner every file must have) and their profile from
the machine's profile list. The change is to **always pass the bait's own
person**, never `cfg.User`. A unit test should plant baits for two fake
people and check that a path in person A's profile is refused when the guard
is built for person B. That is the guarantee that a mix-up can't turn into a
write into someone else's folder.

### 2.5 Flight recorder, network record, autopsy

- **Flight recorder**: `RealStores` runs once per protected person. Store IDs
  get the person's SID in front (`<sid>/chrome`) so two people's Chrome don't
  merge. On Windows that means one audit rule per real store folder per person
  (`state.RecorderDirs` already lists every folder, so uninstall still clears
  them all). The "Windows was logging too many opens" brake works per folder,
  so it is per person automatically.
- **Network record**: machine-wide, as today.
- **Autopsy**: `autopsy.Case.User` becomes two fields:
  - `Owner`: whose bait was read. It decides which real stores to ask the
    recorder about. Ask about **all** people's stores, because a stealer
    running as an admin can read every profile;
  - `Runner`: the account the caught program ran as (the engine already
    records it, `engine.sids`). The staged-file search (its Temp folder,
    Startup folder, LaunchAgents, autostart) looks in the **runner's**
    folders, not the protected person's. Today it looks in `cfg.User`'s, which
    is wrong when the program ran as someone else.
- The hard-coded `C:\Windows\Temp`, `C:\Users\Public`, `C:\ProgramData` in
  `autopsy/staged_windows.go` come from `sysenv` instead (Windows installed on
  another drive).

### 2.6 Alerts: who sees what, in which session

Phone alerts stay as they are: one set of phone settings for the PC (the
owner's phone). The message names the account when there is more than one.

On the PC, the rule is: **the person it's about, plus every administrator
who is signed in.**

| Who | What they get |
|---|---|
| The affected person (the bait's owner, or the account a caught program or miner ran as), if they are an **admin** | The full app, elevated with no prompt (today's behaviour) |
| The affected person, if they are a **standard user** | The locked view: "ABA stopped a program in your account before it could send anything. An administrator needs to look at it." No paths, no program details. |
| Any **other administrator** with an active session | The full app (they can answer) |
| Other **standard users** | Nothing. It isn't about them, and the details are someone else's. |

- **Not there right now**: each open alert remembers which people have
  seen it (`alert.SeenBy []sid`, written when the app or popup says it showed
  it: the existing `AppShownFile` marker gives the session; the session gives
  the person). On sign-in, unlock or reconnect (2.2) the service opens the
  app (or popup) for any open alert that person should see and hasn't. Once
  per alert per person. Alerts that were answered meanwhile aren't shown;
  the app's history has them.
- **Nobody signed in at all**: the phone alert goes as today. The desktop
  alert waits for the first sign-in of an affected person or an admin.
- **Two admins at once** (Server, multi-session Windows): both get the app.
  The first answer wins. The second app, on its next refresh, shows "Alex
  already answered this: trusted it" instead of the buttons. The state lock
  already serialises the writes. What's needed is for every action to check
  that the alert is still open and say so if it isn't.
- **RDP**: an RDP session is an active session like any other. Nothing
  special is needed. WebView2 works there (software rendering).
- **The fallback popup** follows the same rule. For a standard user it gets
  a trimmed envelope (`notify.ToastAlert` already strips paths) plus a "your
  administrator will see the details" line.
- `session.LaunchApp` and `LaunchWithInput` get a session filter
  (`[]uint32`). The service computes the target sessions from the rule above.
  The per-session `shown-<session>-<id>` markers stay as they are.

### 2.7 Standard users and administrators

The rule doesn't change: **only an administrator can answer** (It's mine,
let it go, end it, settings, trust rules). That is the whole security model
of the elevated app. A standard user can't answer in any account, including
their own, because a stealer running as that user could click the same
buttons (`app-phase0` showed that UI Automation reaches the page).

What the standard user gets, beyond the locked view:
- a plain line saying the program is frozen and their files are safe;
- "Ask an administrator": on a PC with phone alerts, a second short phone
  message ("Sam asks you to look at the alert on <PC>"). It is rate-limited
  to one per alert and needs no new settings. This is optional, a later
  stage.

### 2.8 Trust and ignore rules: per person, with a "everyone" option

- `IgnoreRule` gets `People []string` (SIDs). Empty means everyone, which is
  how every existing rule loads. Old rules keep working unchanged.
- **"It's mine" from an alert** makes a rule for **that person only** (the
  alert's owner and runner). If Alex trusts a backup tool that read Alex's
  baits, the same file reading Sam's baits as Sam is still caught. That's
  the same thinking as today's "only the baits it was seen reading" rule
  (`IgnoreRule.Baits`).
- The app's Trusted list shows whose each rule is, and an admin can widen a
  rule to everyone ("Trust for every account").
- Rules with a path inside a profile (`C:\Users\sam\AppData\...`) only ever
  match that profile anyway. Nothing special is needed.
- `aba ignore add` gets `--person <name>`. Without it the rule covers
  everyone, as today, so scripts keep working.

### 2.9 Learning mode

Learning mode only matters with the Strict preset (Balanced acts only on
critical readers, and learning never holds those back). Keep the machine-wide
switch. Add a per-person end date: when a new account is added after install,
that person gets the same number of learning days from their own start, so a
new account's everyday apps on Strict don't get frozen on day one.
`Config.ActionsFor` takes the person: `learning = machine || person`.

### 2.10 Uninstall

- Remove **every person's** baits, each with their own guard (`Remove(bs,
  person)`): people still on the list, plus people marked `gone` whose
  profile folder is still there. Dependent baits go first, as today.
- Clear the recorder's audit rules on every folder in `state.RecorderDirs`
  (as today: already all of them).
- `CleanRecent` (Recent files / jump lists, being reworked on
  `prerelease-fixes`) for every person.
- WebView2 profile cleanup: already every profile.
- If a bait can't be removed (the account's profile is on a drive that isn't
  there), list it in the kept data folder (`leftovers.json`), so a reinstall
  can finish the job (see edge case L06).

### 2.11 Updates

- An auto-update brings the new service. On first start it migrates the
  config and state (Part 3), then plants for the other accounts (2.2).
- Re-running ABA-Setup or `aba configure` **never changes who is protected**.
  It adds the account it runs as (and, on Windows, the account signed in to
  the session it runs in) if they're missing. That fixes problems 1 and 2
  from Part 1.

### 2.12 macOS and Linux

The same model. The OS-specific parts:

- **Finding people**
  - macOS: local accounts with `UniqueID >= 501`, a home under `/Users` that
    exists, not `IsHidden`, a real shell. Network accounts: only if their
    home is on this Mac. Guest User: skipped.
  - Linux: `/etc/passwd` accounts with `UID_MIN <= uid <= UID_MAX` (from
    `/etc/login.defs`, `uidMin()` already exists), a login shell that isn't
    `nologin`/`false`, and a home that exists. LDAP/SSSD accounts are added
    when they first log in (logind), not by listing the directory.
- **Encrypted or mounted-at-login homes** (systemd-homed, ecryptfs): only plant and check while the
  home is mounted. Otherwise a "missing bait" repair would write into the
  empty mount point underneath.
- **Watching**: eslogger (macOS) and fanotify (Linux) are already
  machine-wide; they just get more paths. Full Disk Access on macOS covers
  every account.
- **Alerts**: macOS shows only the person at the screen. Use the same rule
  (2.6), with "admin" meaning the `admin` group. Show missed alerts when the
  console owner changes. Linux: `People()` already lists everyone with a
  session bus. Filter by the rule, with "admin" meaning `sudo`/`wheel`
  membership.
- **Who installs**: keep `ABA_USER` for scripts. Otherwise protect everyone
  (as on Windows), so `SUDO_UID` being an admin no longer matters.

### 2.13 Build order

1. **Small fix, can ship alone**: problems 1 and 2. On Windows, protect the
   account signed in to the installer's session (`WTSQuerySessionInformation
   (WTSUserName)` of the installer's session ID; fall back to the token
   user). Never switch `cfg.User` on a re-run; if a different admin re-runs
   Setup, keep the protected person and say who it is. Tests: unit tests on
   the decision; a VM test with a standard account and an admin password.
2. Data model and migration (Part 3) with still one person. No behaviour
   change. Tests: load old configs and states, round-trip, rollback.
3. Several people: discovery, planting, guard per person, recorder per
   person, uninstall for all. Tests: unit tests with two fake people; Windows
   CI with a second local account made by the test; VM test with fast user
   switching.
4. Alert routing and showing missed alerts at sign-in.
5. Per-person trust rules and learning.
6. macOS and Linux.

---

## Part 3: migration from today's single-person config

Config version: **7** (NetShield takes 6).

1. **Reading an old config** (`version <= 6`): `config.LoadConfig` turns
   `user` into `people[0]` with `Status: "protected"` and
   `AddedAt: installedAt`. `Variant`, `Embedded`, `Names` and `DecoyBrowser`
   move with it, so the existing baits keep their names.
2. **Reading an old state**: `baits` becomes `people[<that sid>].baits`.
   `persona` becomes that person's persona. Canary tokens in `secrets.json`
   become that person's.
3. **Writing, for two releases**: the new config also writes `user` (the
   first person) and the new state also writes `baits` (the first person's).
   Why: an update that fails its health check rolls back to `rollback.exe`
   (`internal/update/apply.go`), and the old program only knows `user` and
   `baits`. The rollback then still protects the first person correctly and
   ignores the others' baits. They stay on disk, unwatched, until the update
   is tried again. After two releases, drop the old fields.
4. **Then the service adds the other accounts** (2.2). By default that is
   automatic. The first time, the app's Home shows one quiet note: "ABA now
   also protects Sam and Kim. Change this in Settings > People." No phone
   alert.
5. **Installs hit by problem 2** (protected person switched): if the state
   holds baits whose paths sit in a profile other than `cfg.User.Profile`,
   the migration assigns them to the profile's owner (looked up from the
   profile list) instead of losing track of them. Those people become people
   on the list too.
6. **Trust rules**: all existing rules load with `People: nil` (everyone), so
   they behave exactly as before.
7. `aba doctor` gets a "People" section: who is protected, who isn't and why.

---

## Part 4: questions for the owner

Each is a goal question with my recommendation first.

1. **Should ABA protect every account on the PC by itself, including accounts
   made later?**
   *Recommendation: yes.* Every account people sign in to gets its own baits
   from its first sign-in, and an administrator can switch it off for one
   account in Settings.
2. **When something is caught in Sam's account, who should see it on the
   screen?**
   *Recommendation:* Sam (a simple "it's stopped, an admin needs to look" if
   Sam isn't an admin) and every administrator who is signed in (full
   details, can answer). Whoever isn't signed in sees it when they next sign
   in.
3. **Should a person without administrator rights be able to answer an alert
   ("that was me")?**
   *Recommendation: no, admins only, as today.* A stealer running as that
   person could press the same button.
4. **When an admin says "that's mine" about a program in one account, should
   that trust count for every account?**
   *Recommendation: only for that account.* The app offers "trust for every
   account" as a separate choice.
5. **Phone alerts: one phone for the whole PC, saying whose account it was?**
   *Recommendation: yes.* One phone, and the message names the account.
6. **Guest accounts and accounts whose files live on a work/school server
   (roaming profiles): protect them too?**
   *Recommendation: no, skip them, and say so in the app.* Windows deletes or
   copies their files around, which would cause false "bait disappeared"
   alerts and spread fake files to other PCs.
7. **Should the small fix ("protect the person using the PC, not the admin
   whose password was typed") ship on its own before the full multi-account
   work?**
   *Recommendation: yes.* It's small, it fixes the most likely family-PC
   mistake, and it doesn't wait for the rest.

---

## Stage 1, as built (2026-11-29)

- **Who is the person** (`internal/people`): Windows, the account signed in to
  the installer's session (`ProcessIdToSessionId` + `WTSQuerySessionInformation`),
  its folders from its own User Shell Folders while it's signed in (else the
  defaults under its profile); session 0 (SSH, CI, services) or the same
  account: the token user, as before. Linux: `ABA_USER`, the login UID
  (`/proc/self/loginuid`, which `su` and `sudo` keep), the outermost person up
  the process chain, `SUDO_UID`, `PKEXEC_UID`. macOS: `ABA_USER`, the outermost
  person up the process chain, the console owner, `SUDO_UID`.
- **Keep the protected person** (`install.Person`): an install with baits on
  record keeps the person who owns the oldest bait (falls back to the config's
  person); only `ABA_USER` or that account being gone switches. A switch moves
  the catalog baits to the new person's folders.
- **Every bait records its owner** (`BaitState.Owner`, `State.BaitOwners`), filled
  in for older installs by path (`people.FillOwners`: Windows profile list; on
  Linux/macOS the owner of the home folder above). Repair, retire, blend and
  uninstall use the bait's own person (`State.OwnerOf`).
- **Naming the person**: `aba install --user <name>` / Setup `/USER=<name>`
  (an administrator's choice); `ABA_USER` only on Linux and macOS, from
  root's environment. Windows drops it (`sysenv.Clean`): a person's own
  environment mustn't pick whose files are protected.
- **The protected person is kept in state** (`State.Protected`), set by setup;
  the oldest-bait rule only repairs installs from before.
- Installs that already protect the elevating administrator keep doing so
  until every account is protected (owner's call, 2026-11-30); `--user`
  moves them now.
- Still one protected person; the config format is unchanged apart from the
  two new optional state fields (an older version reading this state ignores
  them).
- VM evidence: `~/aba-vm-lab/multiuser-stage1/README.md`.
