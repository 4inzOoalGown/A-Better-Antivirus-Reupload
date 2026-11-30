# Reporting a false positive to antivirus companies

This is for the owner. When VirusTotal shows antivirus engines flagging a
**released** ABA file, report it to the companies behind those engines. Only
report files from a real release (the hashes in that release's
`SHA256SUMS.txt`). Test builds never reach users, so don't report them.

## Where things stand (2026-11-30)

- **The released v0.10.2 `ABA-Setup.exe` needs reporting** (SHA-256
  `31ec5a9c1f97c2f269d58c5ec9a892b6385130642980fc601d07a9be9ff094f7`):
  11 of 72 engines flag it, **Microsoft among them**
  (`Trojan:Win32/Malgent`), plus Kaspersky, Symantec, Sophos and others:
  https://www.virustotal.com/gui/file/31ec5a9c1f97c2f269d58c5ec9a892b6385130642980fc601d07a9be9ff094f7
  The ready-to-paste texts are in [v0.10.2 ABA-Setup.exe](#v0102-aba-setupexe-what-to-send) below.
- What was found (tests from 2026-11-30): nothing inside this Setup is
  malicious-looking. Its two `aba.exe` files are clean in Defender, and a
  fresh build of the very same v0.10.2 source scores 3 of 72 (three
  machine-learning engines that also flag an empty Inno Setup installer),
  with Microsoft, Kaspersky, Symantec and Sophos all clean. Changing any one
  byte of the released file makes Defender stop flagging it. So these are
  detections of **that one file**, added by the companies after many people
  downloaded it and it was uploaded to VirusTotal 50 times. Reporting removes
  them; nothing in ABA needs to change for that.
- The next release: the `ABA-Setup.exe` built from current `main` scores 1 of
  72 (Rising only) and is clean in Defender, even with Defender's strictest
  cloud setting. To keep it clean after users start downloading it, do the
  [release-day step](#on-release-day-tell-microsoft-first) below.
- **Kaspersky on macOS (`HEUR:Trojan-PSW.OSX.Agent.b`)** flags the macOS
  `aba` and `ABA-macOS.pkg` of every release since at least v0.10.2 (1 of
  about 63 engines). Cause, found by blanking strings: the plain list of the
  real browser, keychain and Safari files the flight recorder watches,
  together with the bait catalog: what a password stealer carries. Fixed
  after v0.11: macOS builds carry that list scrambled
  (`internal/baits/storelist.txt` is the readable copy). Local release-flag
  builds of `aba` for macOS: before 3 of 3 flagged by Kaspersky, after 0 of 4
  (arm64 and Intel, two version tags). Windows and Linux keep the list as it
  was: scrambled, it made Elastic flag Windows x64 `aba.exe` (6 of 6
  builds), so they're left unchanged (Elastic 0 of 3). Nothing to report for
  the next release. For already released macOS files, a Kaspersky report
  (below, same text, this detection name) is optional.
- The BitDefender "Generic.GoDiscorder" detection never reached a release; it
  was fixed in #66 (`aba.exe` 0 of 68, `aba-app.exe` 1 of 68).

## Before you report

1. Open the release's `SHA256SUMS.txt` and copy the hash of each Windows
   file: `aba_<tag>_windows_amd64.exe`, `aba_<tag>_windows_arm64.exe`,
   `aba-app_<tag>_windows_amd64.exe`, `aba-app_<tag>_windows_arm64.exe` and
   `ABA-Setup.exe`. `famsvc.exe` (the service) is an exact copy of `aba.exe`,
   so it has the same hash.
2. Look up each hash at `https://www.virustotal.com/gui/file/<hash>`. If
   VirusTotal has never seen the file, upload it from the Mac: Windows
   Defender may delete it on a PC.
3. Write down which engines flag it and the exact name each one uses (for
   example `Generic.GoDiscorder.!s!.E.1E62EB44`).

## BitDefender (also clears 6 more engines)

These engines all use BitDefender's engine, so one report to BitDefender
usually clears all of them within a few days: **BitDefender, eScan
(MicroWorld-eScan), ALYac, Arcabit, VIPRE, Emsisoft, GData**.

- Form: https://www.bitdefender.com/submit. Choose "False Positive", give
  the detection name, and attach the file (the limit is 25 MB, so zip
  `aba.exe` first; `aba-app.exe` is also under 25 MB zipped).
- Also paste the VirusTotal link of the file.
- Text you can paste:

  > A Better Antivirus is an open-source program that protects Windows PCs
  > from password stealers (https://github.com/vulnix0x4/a-better-antivirus).
  > Your engine flags `<file name>` (SHA-256 `<hash>`) as `<detection
  > name>`. It contains Discord's name because it watches decoy Discord files
  > and can send its own alerts to the user's Discord webhook. It does not
  > steal or send anyone's data. The source code and the release checksums are
  > public. Please remove the detection.

If GData, Emsisoft or CTX (`exe.unknown.godiscorder`, which seems to copy
BitDefender's name) still flag it a week after BitDefender has cleared it,
report it to them as well. VirusTotal keeps the official list of where each
company takes reports: https://docs.virustotal.com/docs/false-positive-contacts

## Other engines that show up now and then

- **Microsoft (Windows Defender):** the most important one, because it
  deletes ABA on users' PCs. Sign in with your Microsoft account at
  https://www.microsoft.com/en-us/wdsi/filesubmission, choose "Software
  developer" and "Incorrectly detected as malware", and upload the file from
  the Mac (step by step: [Microsoft](#microsoft-do-this-one-first) below).
- **Bkav, Rising, Huorong:** small engines that use machine learning. Their
  hits come and go. Report them only if they stay for more than one release.
  Their addresses are in VirusTotal's list above.

## v0.10.2 ABA-Setup.exe: what to send

File: `ABA-Setup.exe` from https://github.com/vulnix0x4/a-better-antivirus/releases/tag/v0.10.2
SHA-256: `31ec5a9c1f97c2f269d58c5ec9a892b6385130642980fc601d07a9be9ff094f7`
(check it on the Mac with `shasum -a 256 ABA-Setup.exe` before uploading).

### Microsoft (do this one first)

1. On the Mac, go to https://www.microsoft.com/en-us/wdsi/filesubmission and
   sign in with your Microsoft account.
2. Choose **Software developer** (you publish this file; it is reviewed
   sooner than a home-user report).
3. Product: **Microsoft Defender Antivirus (Windows 10/11)**.
4. Upload `ABA-Setup.exe` (it is about 10 MB, under the limit; no zip needed).
5. "What do you believe this file is?": **Incorrectly detected as malware/malicious**.
6. Detection name: `Trojan:Win32/Malgent`
7. Additional information, paste:

   > This is the installer of A Better Antivirus v0.10.2, an open-source
   > program that protects Windows PCs from password stealers by planting
   > decoy files and stopping programs that read them
   > (https://github.com/vulnix0x4/a-better-antivirus). ABA-Setup.exe is an
   > Inno Setup 6.7.4 installer built by GitHub Actions from the public source
   > (installer/aba.iss). It carries two copies of aba.exe (x64 and Arm64),
   > which your engine does not flag, and runs `aba.exe install`, which
   > installs ABA's Windows service. The SHA-256 above is listed in the
   > release's signed SHA256SUMS.txt. A rebuild of the same source is not
   > detected, and changing any byte of this file removes the detection, so
   > it appears to be a detection of this single file. Users are installing
   > this version now. Please remove the detection.

8. Submit and keep the submission number. Microsoft usually answers in a few
   days by email. If they clear it, Defender stops flagging it after its next
   signature update (users can run "Check for updates" in Windows Security).

### Kaspersky (`Trojan-Downloader.Win32.Bitser.hyn`)

Kaspersky has flagged every released Setup after release (v0.9.0 `.hyt`,
v0.10.1 `.hyh`, v0.10.2 `.hyn`), even the signed v0.10.1, while fresh
builds of the same source are clean. So report each release.

- Look up the hash at https://opentip.kaspersky.com/ and use its request for
  a review, or email the file (zipped, password `infected`, password in the
  mail) to newvirus@kaspersky.com with the subject `False alarm`.
- Paste the Microsoft text above, with the detection name changed to
  `Trojan-Downloader.Win32.Bitser.hyn`. Add: "It downloads nothing in v0.10.2;
  it only runs the aba.exe it carries."

### Symantec, Sophos and the others

- **Symantec** (`Trojan.Malgent!ATN`, ATN means a reputation verdict):
  https://symsubmit.symantec.com/ choose "False positive", file or hash.
- **Sophos** (`Mal/Generic-S`): https://support.sophos.com/support/s/filesubmission
- Ikarus (`Trojan.SuspectCRC`), Google, Sangfor, Rising and DeepInstinct
  usually follow the big ones. Recheck a week after Microsoft and Kaspersky
  have cleared it and report only those still listed (addresses in
  VirusTotal's list above).

Use the same pasted text each time, with that company's detection name.

## On release day: tell Microsoft first

Each new `ABA-Setup.exe` is a new file nobody has seen. Unsigned installers
from a new publisher build their reputation from scratch, and v0.10.2 was
flagged after release. Right after publishing a release (before announcing
it), submit the new `ABA-Setup.exe` and `aba_<tag>_windows_amd64.exe` to
Microsoft as above, choosing **Software developer** and **"I believe this
file should not be detected"** (wording on the form may differ slightly),
with the same text and the new version number. (From the version after
v0.10.2 on, Setup can also download Microsoft's own WebView2 installer from
microsoft.com when a PC lacks it, and runs it only if it is signed by
Microsoft. So for Kaspersky, write that instead of "It downloads nothing".)
Then check the release's
hashes on VirusTotal two or three days later and report whatever appears.

## After reporting

Check again on VirusTotal after 3 to 7 days. On the file's page, click
"Reanalyze" so that VirusTotal asks the engines again; otherwise it shows
the old result.
