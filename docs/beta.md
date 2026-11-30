# Betas: new versions a few days early

Anyone can choose to get new versions of ABA a few days before everyone else, to try them and report problems
before a release reaches every PC. This page explains how that works and how a beta is published.

## For people using ABA

- **App:** Settings → Updates → **Get new versions early (beta)**.
- **Terminal:** `aba update channel beta` (as administrator; `sudo` on macOS and Linux). `aba update channel` says
  which one you're on.

Off by default. What changes when it's on:

- `aba update`, and automatic updates if they're on, also take betas. Automatic updates still check about once a
  day and still never install while something is frozen or the PC is isolated.
- A beta is built, signed and checked exactly like a release: the same release key, the same signed checksum list,
  the same hash checks of every file (the program, the app, the miner trap's pool list), the same rollback if it
  doesn't start.
- When the release comes out, a PC on a beta moves to it like any update. It never stays behind on an old beta.

Installed a beta by hand (its `ABA-Setup.exe` or package from the releases page)? Switch the channel on too, or that
PC waits for the release and then stays on releases.

To go back: switch it off, or `aba update channel stable`. ABA never installs an older version, so a PC that runs a
beta keeps it until a release at least as new is out (the beta of 0.11.0 stays until 0.11.0 itself), and from then
on gets releases only.

## Versions

| | Tag | On GitHub |
|---|---|---|
| A release | `v0.11.0` | a release, "Latest" |
| A beta of it | `v0.11.0-beta.1`, `v0.11.0-beta.2`, … | a pre-release, never "Latest" |

Order: `v0.10.2` < `v0.11.0-beta.1` < `v0.11.0-beta.2` < … < `v0.11.0-beta.10` < `v0.11.0`. A beta always carries
the number of the release it leads to.

Nothing else is a version the updater takes. `v0.11.0-rc1`, `v0.11.0-beta` (no number), `beta-0.11.0-1` and the old
`pre-0.8.0-1` style are ignored by every PC, and the Release workflow refuses to build a `v*` tag that isn't
`vX.Y.Z` or `vX.Y.Z-beta.N`.

### Why this shape

- A beta goes through the same Release workflow as a release (`.github/workflows/release.yml`), so it is built,
  signed and checked by the very same steps. No second workflow that could drift.
- GoReleaser reads `-beta.N` as a pre-release (`release.prerelease: auto` in both GoReleaser files) and doesn't
  make it "Latest" (`make_latest`). Everything that hands out "Latest" keeps handing out the release: the website's
  `releases/latest/download/ABA-Setup.exe` and `ABA-macOS.pkg` links, `install.ps1`, `install.sh`, and every PC on
  the stable channel.
- The Linux job updates the release a second time; it sends the same two settings, or it would turn a beta into a
  normal release (the dry run below showed the old file doing exactly that).
- Windows file properties, the Setup's own version check, the macOS bundle and the `.deb`/`.rpm` all understand
  the `-beta.N` form (the macOS bundle and the Windows numeric version say `0.11.0`; Setup and the packages order a
  beta before its release).

## How the updater chooses

`internal/update/channel.go`:

- **stable:** GitHub's "Latest" release. If that is ever not a plain `vX.Y.Z` release, nothing is installed.
- **beta:** the newest of GitHub's last 20 releases and pre-releases that the updater accepts: a `vX.Y.Z` that is not
  marked as a pre-release, or a `vX.Y.Z-beta.N` that is. Drafts, other tags, a beta published as a normal release and
  a release left as a pre-release are all skipped. So is one that doesn't (yet) have this system's program and signed
  checksum list: while a beta is being published (the Linux and macOS files come a few minutes after Windows'), or if
  a beta was made without one system's files, PCs on that system take the newest one that has them, and move on once
  a complete beta or the release is out. The list of 20 releases with all their files is over a megabyte; it may be up
  to 8 MB (a single release's details stay capped at 1 MB).
- **Without admin rights**, `aba update --check` can't read the config, so it takes the channel from the status file
  the service writes; if that doesn't say (a service from before betas), it asks to be run as administrator rather
  than guess.
- In both: installed only if newer than what's running, and only after the signed checksum list and the file hashes
  check out. `Download` checks again with the PC's channel: a release that doesn't match the rules above, or a beta on
  a stable PC, is refused there too.
- Versions are written exactly `vX.Y.Z` or `vX.Y.Z-beta.N`: the `v` is required and numbers have no leading zeros
  (`v0.11.0-beta.01` and `v01.2.3` are not versions), in the updater, the tag check and Setup alike.
- A PC on a beta fetches its own beta's desktop app and pool list from that beta's release, checked the same way.

The app's "What's new" card already handles betas: a beta shows its release's items, and the release after a beta
still shows what came after the beta someone first installed (`internal/whatsnew`).

## Publishing a beta (maintainers)

Publishing a beta puts a public link on GitHub and reaches every PC on the beta channel: **ask the owner first**,
as for a release.

1. Make sure CI on `main` is green for the commit you want (the full end-to-end runs on Windows, Linux and macOS).
   Never tag a red or unfinished run.
2. Pick the tag: the next release's number and the next beta number, for example `v0.11.0-beta.1` (then
   `v0.11.0-beta.2` for a fix). Leave the CHANGELOG's "Unreleased" heading as it is.
3. Tag that commit on `main` and push the tag:

   ```
   git tag -a v0.11.0-beta.1 -m "v0.11.0 beta 1" <commit>
   git push origin v0.11.0-beta.1
   ```

4. The Release workflow runs. Its first step checks the tag; its last job (`channel`) checks that GitHub shows the
   beta as a pre-release and not as "Latest", and sets it so if not. Wait for the whole run to be green.
5. Check it from outside, as for a release: every `SHA256SUMS*.txt` signature and hash, and that a beta PC picks it
   while a stable PC doesn't (a throwaway `cmd/zz-relcheck` calling `update.Find(ctx, "beta")`, `update.Find(ctx,
   "stable")` and `update.Download`; delete it afterwards). Also:

   ```
   gh api repos/vulnix0x4/a-better-antivirus/releases/latest --jq .tag_name   # still the last release
   ```

6. A few days later, with no problems reported: release it. Rename "Unreleased" in the CHANGELOG to the version,
   push `main`, wait for green CI, and tag `v0.11.0` (the same commit as the last beta, or a later one). It becomes
   "Latest", and beta PCs move to it with everyone else.

**A beta with a problem:** fix it on `main` and publish the next beta (`v0.11.0-beta.2`). PCs that already took the
broken beta can only move forward, so the fix has to be a newer version. To stop more PCs from taking the broken
one in the meantime, delete its GitHub release (keep the tag): `gh release delete v0.11.0-beta.1 --yes`.

**Not a beta:** a one-off test build meant for a few people and no updater (the old `pre-…` tags) still follows the
old rule: a tag that doesn't start with `v`, on a side commit, published by hand with
`gh release create <tag> --verify-tag --prerelease --latest=false`.

## The dry run

The workflow can't be run for real without publishing, so it was checked locally (2026-11-30) with nothing leaving
the Mac: a throwaway clone with its remote pointed nowhere, a tag made only in that clone, and GoReleaser 2.20.3
pointed at a small fake GitHub API on 127.0.0.1 (`github_urls`). The Windows half ran without the Inno Setup step,
which needs Windows; signing was skipped, since the key is a secret (signing doesn't depend on the tag, and the unit
tests check a beta's signed list end to end).

- `v0.11.0-beta.1`: 19 files under their `v0.11.0-beta.1` names, created as a pre-release with `make_latest`
  `false`, both GoReleaser runs; the beta note in its text; "Latest" stayed `v0.10.2`; the `channel` check passed.
- The same with the old `.goreleaser-linux.yaml`: its second pass sent `prerelease: false`, which would have made the
  beta a normal release.
- `v0.11.0` afterwards: a release, `make_latest` `true`, became "Latest"; the `channel` check passed.
- `v0.11.0-rc1`: refused by the first step.
