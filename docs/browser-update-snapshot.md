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

Procmon (stack of the read): the browser process's main thread, `chrome.exe` start → `chrome.dll` → `KernelBase`
(CopyFile), first `Snapshots\157…` made, then each profile folder in turn. A real 158 → 159 update through Google
Updater couldn't be done: Omaha answered "no update" for this Arm64 lab (159 still rolling out), even with a
`TargetVersionPrefix` policy. The trigger is only `Last Version` against the running version, so editing that file is
the same start.

## What ABA does now (`internal/engine/snapshot.go`, `baits.SnapshotCopies`)

A genuine browser's read of its fake profile is let go, with a log line and no alert, when **all** of these hold:

- the read is a file the snapshot copies, directly in the fake profile folder (Login Data, Web Data…; never
  `Network\Cookies`);
- `User Data\Snapshots\<a version number>\<the fake folder>\<that file>` is a regular file (no link, not the bait
  itself through a hard link), the bait's size, on Windows with the bait's time of last write, and **made within 10 s
  of the read**;
- that copy hasn't explained a read already (one copy, one read);
- the browser ran as a browser: not created suspended, not started hidden, not started by a program ABA would stop,
  still running. (A browser in the background with no window, started at sign-in, may.)

ABA waits for the copy (up to 3 s) only while a snapshot folder made in the last 2 minutes is there; otherwise nothing
changes in how fast the alert comes.

## What a stealer could do with this

Code inside the browser that reads the fake profile is still one read more than the copies the browser made, so it is
caught, snapshot or not. To get through it would have to make a fresh, matching copy in the browser's snapshot folder
for each file before reading it: a stealer that knows ABA that well can already skip the fake profile, which the
browser's `Local State` doesn't list. So this adds no way around the trap that wasn't there. The copies themselves
(`Snapshots\<version>\Profile N`) are fake data and aren't baits; a stealer reading only those isn't seen by this trap.
