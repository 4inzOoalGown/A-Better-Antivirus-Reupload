# Reporting a false positive to antivirus companies

This is for the owner. When VirusTotal shows antivirus engines flagging a
**released** ABA file, report it to the companies behind those engines. Only
report files from a real release (the hashes in that release's
`SHA256SUMS.txt`). Test builds never reach users, so don't report them.

## Where things stand (2026-11-29)

- No released file has the BitDefender "Generic.GoDiscorder" detection. It
  came with the desktop app's second stage (#57, not yet released) and is
  fixed before the next release (branch `av-fp-2`): test builds of `aba.exe`
  went from 8 of 68 engines to 0 of 68, and `aba-app.exe` from 9 to 1
  (Bkav). So there is nothing to report to BitDefender now. After the next
  release, look up its hashes as below and report only what shows up.
- Worth reporting now: the released **v0.10.2 `ABA-Setup.exe`** (SHA-256
  `31ec5a9c1f97c2f269d58c5ec9a892b6385130642980fc601d07a9be9ff094f7`) is
  flagged by 11 of 68 engines, **Microsoft among them**
  (`Trojan:Win32/Malgent`), plus Kaspersky, Symantec, Sophos and others:
  https://www.virustotal.com/gui/file/31ec5a9c1f97c2f269d58c5ec9a892b6385130642980fc601d07a9be9ff094f7
  The v0.10.2 `aba.exe` itself is 1 of 68 (Rising only).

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
  https://www.microsoft.com/en-us/wdsi/filesubmission, choose "Home customer"
  and "Incorrectly detected as malware", and upload the file from the Mac.
- **Bkav, Rising, Huorong:** small engines that use machine learning. Their
  hits come and go. Report them only if they stay for more than one release.
  Their addresses are in VirusTotal's list above.

## After reporting

Check again on VirusTotal after 3 to 7 days. On the file's page, click
"Reanalyze" so that VirusTotal asks the engines again; otherwise it shows
the old result.
