# Ransomware undo

ABA freezes ransomware when it reaches a bait (the two-folder rule, PR #33), but whatever it encrypted before that,
and in the tenth of a second before the freeze, used to be gone. **Ransomware undo** keeps the system's own
point-in-time copies of the disk (Volume Shadow Copies on Windows, APFS local snapshots on macOS), and after a
ransomware catch it shows exactly which of your files the attack changed and puts them back as they were before it
started.

It is **off until you turn it on yourself** (it uses disk space): in the app's **Settings › Undo**, or with `aba undo
on`. Nothing offers it or turns it on for you (owner decision, 2026-12-01): the welcome tour has no undo step (an
install whose `welcome-tour.json` still lists `undo` from before has it dropped: never asked, never owed, no
"Finish setting up" for it), the terminal setup (`aba configure`) doesn't ask, and the "What's new" card after an
update only says it exists, with one button that opens Settings › Undo (no "Turn on"). For administrators
scripting installs, `aba install --undo` (Setup's `/UNDO=1`) stays an explicit opt-in.

Code: `internal/undo` (policy, planner, restore, per-system snapshots), `internal/service/undo.go` (schedule,
pruning, the tripwire on ABA's copies), `internal/cli/undo.go` (`aba undo`), the app's Settings panel and the
report's "Undo the damage" section.

It adds to what Windows and macOS already do rather than repeating it: it doesn't detect ransomware itself (Defender
does; ABA's baits do), it only gives a catch a way back.

## What it protects

- **Whose files:** the protected person's (`config.User`): their user folder, minus app data (`AppData` on Windows,
  `Library` on macOS) and the dot-folders at its top (`.cache`, `.config`...). Desktop, Documents, Pictures, Music,
  Videos, Downloads and any folder of their own in there are covered.
- **What is copied:** the whole volume (disk) those folders are on. That's how the systems make these copies: whole
  volumes, copy-on-write, so a copy costs only what changes after it. Folders moved to another disk (a Documents on
  `D:`) are covered by a copy of that disk as well.
- **Not covered:** files outside the user folder; OneDrive / iCloud files that are only in the cloud (the copy holds a
  placeholder, not the file: OneDrive's own "Restore your OneDrive" and iCloud's "Restore files" do that); network
  shares; Linux (see below).

## How the copies are made

### Windows: Volume Shadow Copies

- Made through Windows' own documented backup API (`vssapi.dll`: `IVssBackupComponents`), the way backup programs
  make them, **never by running `vssadmin` or `wmic`** (running those is a classic ransomware pattern that antivirus
  heuristics watch). Context `VSS_CTX_CLIENT_ACCESSIBLE`: persistent, no application writers involved (fast, nothing
  is paused), and the same kind System Restore uses, so the copies also show in Explorer's **Previous Versions** tab.
- **ABA's own copies are known by their IDs**, written to ABA's state the moment Windows hands them back (the
  admin-only `state.json`, `undo.copies`) and to an append-only journal next to it (`undo/copies.log`: every copy
  made, deleted or found gone). If the state ever loses one (a write that failed), the service puts it back on record
  from the journal, so ABA's copies are always deleted when they should be and never left behind. ABA never
  deletes, changes or counts as its own a copy it didn't make: System Restore points and other backup programs'
  copies are left exactly as they are. A restore may *read* the others (read-only, harmless) when they hold the
  version from before an attack.
- **Disk-space cap: 3 % of the disk for ABA's own copies** (choices 2, 3, 5 %). It counts **only ABA's share**:
  what everyone else's copies (System Restore's) held when ABA had none on that disk is its baseline, and only
  what's above it counts, so a big System Restore doesn't starve undo (doctor and Settings note it when System
  Restore alone takes more than the cap). At the cap, no new copy is taken, and over it ABA lets go of its own
  oldest copy at each check (never the newest, never one held for a catch, never anyone else's). That is what
  keeps ABA's copies to 3 %, whatever Windows' own limit below is.
- **Windows' shadow storage limit.** All shadow copies of a volume, System Restore's and ABA's, share one storage
  area ("shadow storage") with one maximum size, and when it's full **Windows deletes the oldest copies, whoever's
  they are** (restore points too), and does so at once if the maximum is set below what the copies hold (seen in the
  lab). So ABA never makes a maximum smaller than what the person, System Restore or Windows had set. What it does
  (`FitLimit`, at every check while undo is on):
  - **a maximum already there** (System Restore's own, typically 3-5 %, or one an administrator set): **raised by
    ABA's cap** (5 % becomes 8 %), so ABA's copies get their own room on top and never push System Restore's points
    out sooner. What it was is remembered;
  - **unlimited, or half the disk or more:** left alone (remembered as it is): there's room, and ABA's own pruning
    keeps its share at the cap. (An unlimited one ABA created counts as larger than any cap: it's lowered only
    once the copies fit, like any other lowering.);
  - **none yet:** client Windows doesn't let programs create the area (`AddDiffArea` answers "not implemented"), so
    Windows makes it at ABA's first copy with its own default (10 % in the lab). That one is ABA's: right after the
    first copy (when it holds only that copy) it's set to the cap;
  - **the cap changed later** (or the default went from 10 % to 3 %, see below): the maximum ABA set follows it, up
    at once, down never below what it was before ABA and only while what the copies hold now is at least half a
    percent of the disk under the new maximum. Until then it stays as it is and the next check (every 30 minutes)
    tries again, while ABA's pruning brings its own copies down to the cap. So lowering the cap never makes Windows
    delete a copy, ABA's or anyone's;
  - **someone changed it since ABA set it or looked** (an administrator in System Protection, lowering or raising
    it): it's theirs. ABA marks it so, never changes it again (and never puts it "back"), and `aba doctor` and
    Settings say so.
  - **ABA's state can't be read or saved** (a scanner holding `state.json`): nothing changes that check. The record
    of what the maximum was before ABA is saved *before* the maximum is changed, and if Windows refuses the change
    the record goes back; so ABA never takes the maximum it set itself for the person's own.
  **Once undo is off and ABA's last copy on that disk is gone, or ABA is uninstalled, it's put back** to what it
  was. Not while ABA's copies are still there (turned off, they stay up to "keep"): putting it back then would leave
  them pushing System Restore's points out. The service puts it back at its first check after the last one goes.
  And only if what the copies left hold is at least half a percent of the disk under it; else it stays and ABA
  says so, rather than have Windows delete System Restore points to fit. A maximum ABA created or left alone has
  nothing to put back.
- **From the old 10 % default** (before 2026-12-01; only test machines had undo then): a config that never chose a
  cap gets 3 % from the next start. ABA stops taking copies while its share is over 3 % and lets go of its own
  oldest one per check (one at a time; copies also age out after 3 days); the maximum it had raised comes down to
  what it was before plus 3 %, or to 3 % where ABA created it, once the copies fit under that with room to spare,
  never sooner. Nothing of System Restore's is touched. A cap chosen explicitly then (`--cap 10`, `15`, `20`) is
  kept as it is, though no longer offered (Settings › Undo shows it as one more choice, "10 % (your earlier
  choice)", until another is picked). A maximum the old rule left alone because it was already above the cap (an
  administrator's 12 %) is now raised by the cap like any other (12 % becomes 15 %), and put back to 12 % later.
- **Free-space floor.** No new copy while less than 10 % of the disk is free; ABA lets go of its own oldest copies
  first. (Windows also drops the oldest copies by itself when the storage area can't grow.)
- **At most 32 of ABA's copies per disk.** Windows keeps at most 64 copies per volume and drops the oldest
  (possibly a System Restore point) past that; ABA stays well under: at 32 it takes no new copy, held or not. A copy dated a day or more in the future (the
  clock was wrong when it was made) is let go: its age can't be told.
- **Coexistence.** Copies are made in the client-accessible context with no application writers (nothing is paused;
  about 1 s in the lab); they show in Explorer's Previous Versions tab like System Restore's. Two copies can't be
  made at the same moment (`VSS_E_SNAPSHOT_SET_IN_PROGRESS`): the one that loses says so and the next check tries
  again.

### macOS: APFS local snapshots

- Made with `tmutil localsnapshot` (Time Machine's local snapshots of the data volume; Apple doesn't let other
  programs make APFS snapshots of their own without a restricted entitlement). Their names are
  `com.apple.TimeMachine.<date>.local`; ABA records the dates it made, and only ever deletes those
  (`tmutil deletelocalsnapshots <date>`). Time Machine's own local snapshots are left alone (a restore may read
  them).
- **macOS deletes local snapshots after 24 hours, and sooner when space runs low**, whoever made them. So on a Mac,
  "keep" is at most a day: a Mac must be restored within a day of a catch. ABA doesn't take a copy while less than
  10 % of the disk is free. APFS doesn't say how much a snapshot holds, and macOS gives no per-program limit for
  local snapshots, so **the disk-space cap doesn't apply on a Mac** (Settings › Undo doesn't show it; `--cap` is
  ignored there): macOS's own thinning is the cap (a day, and sooner when space runs low).
- To read one, ABA mounts it read-only (`mount_apfs -o rdonly,nobrowse -s <snapshot>`) in a private folder of
  its own, and unmounts it after.

### Linux: not available

Decided not to build it for now (no half solution):
- ABA's ransomware rule itself doesn't work on Linux: fanotify doesn't say an open was for writing, so there is no
  "overwrote documents in two folders" catch to undo from (README, Honest limitations).
- Most Linux desktops keep home folders on ext4, which has no snapshots. btrfs (Fedora, openSUSE) could do it with
  read-only subvolume snapshots; ZFS and LVM-thin need setups that aren't any distribution's default. If the
  ransomware rule ever works on Linux, btrfs is the place to start.
The app and `aba undo` say "not available on Linux" with that reason.

## When copies are taken (defaults, all settings)

| setting | default | choices | CLI |
|---|---|---|---|
| on/off | **off** until you turn it on (Settings › Undo) | | `aba undo on` / `off` |
| a copy every | **4 hours** while the computer is on | 2, 4, 8, 24 h | `--every 4h` |
| keep copies for | **3 days** (Mac: 1 day, macOS's limit) | 1, 3, 7 days | `--keep 3d` |
| disk space at most | **3 %** of the disk for ABA's copies (Windows; a Mac has none, see above) | 2, 3, 5 % | `--cap 3` |
| free-space floor | **10 %** of the disk free (no new copy below it) | fixed | |

3 % (owner decision 2026-12-01: 10 % was far too much) still fits the other defaults: copies are copy-on-write, so
together they hold about what changed on the disk since the oldest one, not 18 whole disks. A disk where a couple
of GB change a day holds 3 days of copies in about 6 GB, under 3 % of a 256 GB disk (7.7 GB). On a disk that
changes more (a big Windows update, a game download), ABA lets go of its oldest copies first, so fewer days are
kept while the newest copies, the ones a restore needs most, stay; nothing else changes. If someone wants more
days, 5 % is a click away.

- One is taken right after turning it on, and at service start when the newest is older than the interval.
- **After a catch of a stealer or loader** (a critical catch of a reader, a clipper or a miner), one more, at once
  (at most one an hour): ransomware often comes second, after a loader or stealer got in.
- **Not after a catch of something overwriting or deleting baits**: a copy then would hold the damage.
- **Every critical catch of a program that went at files** (ransomware usually reads a file before it rewrites it,
  so it's mostly caught as a reader) **holds** the copy its restore would use (ABA's newest from before it started,
  one per disk, so catches can't pile held copies up) for 14 days, or until its files are restored, beyond the keep
  setting, so pruning can't take the good version while you decide. (Windows can still
  drop them if the disk fills; macOS still deletes after a day.)
- **Not "just before the freeze":** ABA doesn't know ransomware is coming before it touches a bait, and a copy takes
  a second or more; any copy taken at the catch is after the damage.
- **Turned off** (the app, `aba undo off`, Setup's `/UNDO=0`), ABA takes no new copies, and **its copies stay until
  they're older than "keep"** (and Windows' shadow storage limit stays where ABA set it until the last is gone),
  when the service lets them go: whatever turns undo off (a program clicking in the
  app) can't take the copies with it. The service says once that undo went off, as a warning on the desktop and
  the phone; the app opens on it as a notice ("Heads up.": no program was caught). Only `aba uninstall`, or `aba undo off --delete-copies` typed at a terminal (it asks first), deletes them
  at once.
- One job on the copies at a time: taking one, letting them go, turning undo off, and a preview with its restore
  hold a lock shared by the service and the CLI (`undo/.lock`), so nothing is let go of between a preview and its
  restore.
- The service looks after the copies every 30 minutes (and 2 minutes after it starts, and right after a setting
  changes): the journal reconciled, ABA's copies older than "keep" (unless held), beyond 32, or needed to get back
  under the cap or above the floor deleted, oldest first, the limit fitted, a copy taken when one is due, each
  disk's room noted for the app. Not more often: each look wakes the Volume Shadow Copy service.

## Undo after a catch

ABA knows which program it froze and when it started (the autopsy's `processStart`, from the operating system's
process creation time) and when it was stopped (the freeze). It doesn't record each file the program wrote: a
per-process record of every write to your folders all day (Windows' Kernel-File ETW events, as the roadmap noted)
costs a lot for what it adds here, because the copy itself shows what changed. What decides each file:

1. **When it started:** the caught process's own start time if it still runs (frozen); else the autopsy's start of
   everything frozen with it; else (it had exited, nothing known) the copy's time: everything since counts.
2. **The copy to restore from:** the newest copy (ABA's or the system's) taken **before it started**. If it started
   before every copy (it ran a long time before it struck, or an older frozen copy of the same program is still
   around), the newest copy from before the catch, and everything changed since that copy counts (the preview says
   so). No copy from before the catch: undo can't help and says so.
3. **The window:** from when it started to when it was stopped (plus 10 seconds); if it had already exited, to the
   catch; if it wasn't stopped (the "Alert only" response, or freezing failed), to now, with a warning to end it
   first.
4. **Each file in the user folder**, compared by name, size, modified time and change time (Windows' NTFS change
   time, the Unix ctime: ransomware that puts a file's modified time back still moves its change time):
   - same as in the copy: untouched;
   - **changed in the window, and scrambled** (its first bytes, where a file's format is written, aren't the
     copy's any more, or it turned to noise): damaged. Restored: the damaged one is kept next to it, renamed
     `name (damaged copy).ext`, and the copy's version takes its place;
   - **changed in the window, but not scrambled** (an app of yours saving at that moment): listed, left as it is
     unless you tick "Also restore these" (`--unsure`);
   - **gone, and its folder changed in the window:** deleted or renamed by the attack. Restored to its place;
   - changed **before** the program started: your own edit. Left alone, listed;
   - changed **after** it was stopped: your own work since. Left alone, listed;
   - **new files that appeared in the window** (the encrypted copies, `photo.jpg.locked`, and ransom notes): left
     where they are, listed, so you can delete them once you've checked;
   - ABA's baits are never read or written by a restore (the health check puts them back itself): known by path
     and by file identity from the folder listings (a bait the attack renamed after the copy, a bait moved away
     before, a hard link to one), so nothing is ever opened that could be a bait (reading one would make ABA catch
     its own tool: the lab showed it). Nor links, junctions, cloud-only files, system files, or a folder's own notes
     (`.DS_Store`, `Thumbs.db`, `desktop.ini`).
5. **Conflicts:** a restored file never overwrites anything silently. Something new in the file's place that wasn't
   there before (you saved one since) stays, and the restored one comes back as `name (restored).ext`. An existing
   name gets ` 2`, ` 3`... Folders the attack deleted are made again.
6. **Where it writes:** each folder a restore writes in (the user folder, a Documents moved to D:\) is opened
   without following a junction or link at it, must be the person's when it's outside their profile, and must be
   the very folder the preview looked at (its file identity is in the plan, and checked again on the folder the
   restore actually holds open). Everything below goes through `os.Root`, which never leaves that folder, also on
   the copy's side. So swapping a folder for a junction to System32 between the preview and the restore gets
   nothing written there.
7. **How a file is written back:** read from the read-only copy, written to a temporary file in the same folder,
   flushed, made the person's (Windows: owner the person, permissions from the folder; Mac: owner, permissions and
   extended attributes such as Finder tags from the copy) through the open file, never its path, given the copy's
   modified time, then linked into place with a hard link, which fails rather than replace anything (on a disk
   without hard links, a rename that doesn't replace: `FILE_RENAME_INFORMATION` without ReplaceIfExists,
   `renamex_np(RENAME_EXCL)`). The damaged one is moved aside the same way. Windows' read-only and hidden marks
   come back from the copy. A file that changed again since the preview is left alone ("make a new preview"). A
   file the frozen program still holds open can't be moved aside: kill it, then restore again. 999 "(restored n)"
   names taken: that file fails, nothing is overwritten.
8. **Room:** a restore keeps the damaged files, so it needs room for what it brings back plus the 10 % floor; it
   refuses up front without it, and stops a file short of the floor.
9. **The preview is the restore:** the plan has a digest (the copies, the folders and their identity, every file to
   restore). The app passes the preview's digest, and the restore re-looks and does nothing if anything differs
   ("look again").

**Dry run first.** The report's "Undo the damage" shows the plan before anything changes: what will be restored (and
from which copy), what stays as it is and why, and the new files left in place. "Restore these files" does it;
afterwards it says what was restored and anything it couldn't (a file still held by the frozen program: kill it
first). A record of each restore is written to `undo/restore-<alert>-<time>.json` in ABA's data folder.

CLI:

```
aba undo                         on or off, the copies, space used
aba undo on [--every 4h] [--keep 3d] [--cap 3]
aba undo off                     stop; ABA's copies age out (--delete-copies: delete them now, asks first)
aba undo now                     take a copy now
aba undo list                    every copy on this computer (ABA's and the system's)
aba undo preview <alert-id>      the dry run
aba undo restore <alert-id>      do it (asks first; --yes doesn't)
  --path <file or folder>        only that part
  --from <copy>                  a different copy than the automatic choice
  --plan <digest>                only if a fresh look finds exactly the preview's plan
```

Without a catch (ransomware ABA didn't stop, or anything else): `aba undo restore --path <folder> --from <copy>`
puts back everything in that folder that differs from that copy, keeping today's versions as
`name (before undo).ext`. On Windows, Explorer's Previous Versions tab works on ABA's copies too.

## Ransomware that deletes the copies

Ransomware commonly deletes shadow copies first (`vssadmin delete shadows`, WMI). **That needs administrator
rights**: ransomware running as you can't, and ABA freezes it before it can ask for them. It can't do it through
ABA either: turning undo off (even by clicking in the app) leaves ABA's copies to age out and raises a warning, and
only an administrator at a terminal or uninstalling deletes them. Ransomware that already runs as administrator (or
as root on a Mac) can delete them, and no program without a kernel driver can stop it; ABA says so plainly. What ABA
does:
- It **tells you** when its own copies vanish and Windows didn't drop them for space (the newest went, or all of
  them at once, while the storage wasn't full): a critical "Something deleted ABA's restore copies" alert, desktop
  and phone. That's the moment to unplug, before the encryption starts.
- It checks every minute, cheaply (it looks for each copy's device, which doesn't wake the shadow copy service), and
  asks the shadow copy service before it alarms. Windows dropping copies itself is no alarm: the oldest only while
  the storage or the disk was nearly full, anything Windows' own System log records since the copies were made
  (volsnap events 25, 33, 35, 36: deleted to make room, or because the storage couldn't grow), or a feature update
  (Windows' install date moved: it drops every copy). That's told quietly (a note in History, no popup). Each copy is told about once; Settings and `aba doctor` show it as a warning for a week.
On a Mac, macOS deleting snapshots after a day or under low space is normal, so the Mac only reports it in
`aba doctor`.

## Uninstall, doctor, health

- `aba uninstall` deletes ABA's copies (only ABA's) and puts the shadow storage limit back as it was (where that
  can't delete anything); the restore records stay with the alert history unless `--purge`.
- `aba doctor` checks: undo on and supported; the newest copy isn't older than twice the interval; space used vs
  the cap; free space vs the floor; ABA's copies still exist; on Windows, that the Volume Shadow Copy service isn't
  disabled. `--fix` takes a copy now.
- The service's health list (Home in the app) has a "Ransomware undo" line.

## Testing

- **Unit tests** (`internal/undo`): the policy (due, prune by age/count/cap/floor/clock, holds), the limit
  (`FitLimit`, `LimitBack`), the planner (every case above on two real folders), the restore (exact bytes and
  times, renames, conflicts, a folder turned into a link, a renamed bait never read), the cap's default and the
  move from 10 % (`TestCapLoweredFromTheOldDefault`). That nothing offers it: no tour item (`internal/tour`, an old
  "undo" dropped), no setup question (`internal/ui`), the What's new item only opens Settings
  (`internal/whatsnew`). The app's actions (`internal/appapi` parity) and the page (`cmd/aba-app/uitest/
  undo.test.mjs`: Settings › Undo, no tour step, the report's Undo the damage, hostile file names as text;
  `whatsnew.test.mjs`: the card's button opens Settings › Undo and turns nothing on).
- **CI** (Windows runner, elevated): `TestLabShadowCopies` makes, reads and deletes a real shadow copy and checks no
  other copy changed.
- **VMs** with a harmless ransomware simulator (kept in the lab, not in ABA: AES-CTR with a published key, four
  behaviours: encrypt in place and rename, write an encrypted copy and delete the original, encrypt in place,
  encrypt in place and put the modified time back; drops a note; refuses to run without a lab marker file):
  Windows 11 Arm (VMware linked clone of ABA-Edge-Lab `base`, also the x64 build under emulation) and macOS 26
  (private Tart clone). Evidence: `~/aba-vm-lab/ransomware-undo/README.md`.
