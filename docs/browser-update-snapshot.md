# The browser's update snapshot and the fake profile (issue #81)

## What happened

A person on Windows 11 with ABA v0.10.2 got "Something inside your Chrome read a bait: its internet is cut" right
after Chrome updated itself (Chrome was on `chrome://whats-new`). The reader was the genuine `chrome.exe`, started by
Explorer, and it read `User Data\Profile 15\Login Data`: ABA's fake profile.

## Why Chrome reads a profile it doesn't know

Chromium's downgrade support (`chrome/browser/downgrade/`). On every start, before anything else,
`DowngradeManager::PrepareUserDataDirectoryForCurrentVersion` (called from `ChromeBrowserMainParts`, then
`UpdateLastVersion`) compares the running version with `User Data\Last Version`. When the milestone changed (158 to
159) **and** snapshots are on, it calls `SnapshotManager::TakeSnapshot(<last version>)`:

- `GetUserProfileDirectories` lists `User Data` with a `FileEnumerator` and takes every folder named `Default` or
  `Profile <number>` (`IsProfileDir`), **not** the profiles in `Local State`. The fake profile matches.
- For each, it `base::CopyFile`s `CollectProfileItems()` (snapshot_file_collector.cc): Preferences, Secure
  Preferences, History, Favicons, Top Sites, Bookmarks, Sessions, Affiliation Database, **Login Data**, Login Data For
  Account, **Web Data**, Strike Database, Cookies (the profile's root `Cookies`, not `Network\Cookies`), into
  `User Data\Snapshots\<last version>\<folder>\`. On Windows `base::CopyFile` is `::CopyFile`, which keeps the file's
  time of last write.

Snapshots are on only when `DowngradeManagerDelegateImpl::UserDataSnapshotEnabled()`: `base::IsEnterpriseDevice()`
(Windows: `IsEnrolledToDomain() || IsJoinedToAzureAD()`, a domain or a Microsoft Entra join of any kind that
`NetGetAadJoinInformation` reports, which seems to include a work account added under Settings › Accounts › Access
work or school; Mac: enrolled in device management) or a valid Chrome Browser Cloud Management
token. That's why the 4-hour normal-use session in the lab (a plain home PC, no version change) never saw it. Edge and
Brave share the code. Firefox has nothing like it.

The only other Chromium code that names `Profile N` folders (`ProfileManager::GenerateNextProfileDirectoryPath`,
`ProfileMetricsServiceFactory`) never lists the folder or opens a profile it doesn't know.

## Lab (issue81 lab, Windows 11 Arm, Chrome 158.0.8127.89, 7 real profiles, fake "Profile 29")

| run | ABA | result |
|---|---|---|
| normal start | v0.10.2 | nothing read |
| `Last Version` = 157 (an update), home PC | v0.10.2 | no snapshot, nothing read |
| `Last Version` = 157, Chrome cloud-management token set (enterprise) | v0.10.2 | `Snapshots\157.0.8103.81\Profile 29\Login Data` + `Web Data` copied; **critical alert, internet cut** (same as the report) |
| the same through `chrome://restart` (the "Relaunch" button path) | v0.10.2, main | **critical alert** each time |
| relaunch, and start from Explorer | this fix | copies made, **no alert**; ABA's log: "Chrome copied … its own backup …" |
| code injected into that Chrome 8 s after its snapshot, reading the fake Login Data | this fix | **critical alert** (the copy already explained the snapshot's read) |
| ChromElevator v0.20 against Chrome, `Last Version` old | this fix | **caught**, instant freeze 521 ms, Chrome + ChromElevator frozen |
| profile picker, adding a profile | this fix | no alert |

After the review of PR #88 (rebuilt lab, fake "Profile 14", ABA main via the real Setup with the branch swapped in):

| run | result |
|---|---|
| managed PC, `Last Version` 157, start from Explorer | copies made, **no alert** |
| the same through `chrome://restart` | copies made, **no alert** |
| code injected into that Chrome 8 s after its snapshot | **critical alert** |
| a forged fresh "snapshot copy" (same size and time) in `Snapshots\1.0.0.0`, then code injected into a Chrome open for 5 minutes | **critical alert**, no wait |
| ChromElevator v0.20 against Chrome | **caught**, instant freeze 150 ms |

Procmon (stack of the read): the browser process's main thread, `chrome.exe` start → `chrome.dll` → `KernelBase`
(CopyFile), first `Snapshots\157…` made, then each profile folder in turn. A real 158 → 159 update through Google
Updater couldn't be done: Omaha answered "no update" for this Arm64 lab (159 still rolling out), even with a
`TargetVersionPrefix` policy. The trigger is only `Last Version` against the running version, so editing that file is
the same start.

## What ABA does now (`internal/engine/snapshot.go`, `baits.SnapshotCopies`)

A genuine browser's read of its fake profile is let go, with a log line and no alert, when **all** of these hold.

The reader (checked first; nothing is waited for otherwise):

- **Windows:** it's the browser's **main process** (TakeSnapshot runs on its main thread), which **started at most 2
  minutes before the read** (the read's own time, from the event log, which can bring word of it minutes late); the
  browser ran as a browser (not created suspended, not started hidden, not started by a program ABA would stop, still
  running) and **isn't driven by another program**: no `--headless`, no remote debugging, no window placed off
  screen. Only `--no-startup-window` (Chrome started in the background at sign-in) is allowed.
- **macOS:** the same, asked of the reader itself: its command line has no `--type=` (the browser process, not a
  helper), none of those switches, and it started at most 2 minutes before the read. ABA's browser facts (starter,
  windows) are Windows-only, so this is the Mac's whole check.
- **Linux:** never. Chromium only takes snapshots there under Chrome's cloud management, and ABA can't turn Linux
  process start times into clock times to check the start.

The copy:

- the read is a file the snapshot copies, directly in the fake profile folder (Login Data, Web Data…; never
  `Network\Cookies`);
- the `Snapshots` folder has at most 64 entries (Chrome keeps 3 snapshots); with more, ABA doesn't look at all;
- `Snapshots\<a version number>` was made at most 2 minutes before the read;
- `Snapshots\<version>`, and `<the fake folder>` in it, are plain folders (not a link, junction or other reparse point
  themselves); the copy is a plain file, opened once for its attributes only (no oplock is waited on or broken), not
  a link itself, and is not the bait itself under another name (file ID). On Windows these looks are package
  safefile's (`FileAttrs`, `DirCreated`): a local drive only, and a link in a folder on the way only when it leads to
  another folder on a local drive (a `User Data` moved by a junction), checked the same way; each look is bounded;
- it's the bait's size, on Windows with the bait's time of last write (`CopyFile` keeps it; on a Mac
  `copyfile(COPYFILE_DATA)` doesn't), and **made within 10 s of the read**;
- that copy hasn't explained a read already (one copy, one read; marks are let go after 30 minutes).

ABA spends at most 2 s on one read (looking included), waiting only while a snapshot folder made in the last 2 minutes
is there.

macOS: `base::CopyFile` is `copyfile(from, to, NULL, COPYFILE_DATA)` (base/files/file_util_apple.mm). Checked on a
Mac: the copy is a new file, with its own birth time and time of last write (now), and the same size, so the 10 s
birth-time check works. Not checked end to end in a macOS VM with an MDM-enrolled Chrome.

## What a stealer could do with this

Code inside the browser that reads the fake profile is one read more than the copies the browser made, so it is
caught, snapshot or not. Code in a browser that has been open more than 2 minutes, in one of its other processes, or
in one driven by another program gets no pass at all, however good a copy it plants (lab: forged copy, alert). What's
left: code inside the browser's main process within its first 2 minutes after an update, on a managed PC, that plants
a fresh matching copy for each file before reading it. A stealer that knows ABA that well can already skip the fake
profile, which the browser's `Local State` doesn't list. So this adds no way around the trap that wasn't there.

## Follow-up

The copies (`Snapshots\<version>\Profile N`) are fake data and aren't baits: a stealer that reads only those isn't
seen by this trap. Watching them as baits of the same fake profile (preferred over deleting them as SYSTEM, which a
planted link could turn against another folder) is more than this fix and is left for later.
