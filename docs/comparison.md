# How ABA compares

ABA is not an antivirus, and it isn't trying to replace one. It's a tripwire: it plants fake passwords, wallets and
app data where infostealers look, and freezes whatever goes for them. This page is about where that fits next to the
security you already have. Short version: **keep your antivirus on and add ABA next to it.**

## ABA and Windows Defender

Microsoft Defender Antivirus comes with Windows and does a lot: it recognises known malware by signature and with
Microsoft's cloud, watches how programs behave, scans downloads, and blocks many threats before they ever run.
SmartScreen warns about unknown downloads and sites.

ABA doesn't do any of that, on purpose. It only adds what an antivirus isn't built for:

| | Windows Defender | ABA |
|---|---|---|
| Stops known malware before it runs | Yes | No |
| Scans files and downloads | Yes | No |
| Removes malware that's already there | Yes | No |
| Catches a stealer it has never seen before | Sometimes, by behaviour and the cloud | Yes, if it opens a bait, whatever the file is |
| Freezes a program the moment it reads fake credentials | No | Yes |
| After a catch: which program read what, what started it, whether anything left the PC | Shows what it detected and what it did | Yes, in the report |
| Fake data placed where stealers look | No | Yes |

So the two cover different moments. Defender tries to keep malware out. ABA is for the stealer that got past it,
for example a new build no antivirus has a signature for yet, a game crack you chose to run, or something Defender
was told to allow. ABA catches it by what it does (opening a bait), not by what it is.

ABA works with Defender on and doesn't change Defender's settings. Its service, `famsvc.exe`, is explained in the
[FAQ](FAQ.md#what-is-famsvcexe-file-access-monitor).

## ABA and other antivirus or EDR products

Other antivirus suites work much like Defender: recognising malware, scanning, blocking. What's above applies to
them too.

EDR products (endpoint detection and response) are built for companies. They usually run a kernel driver, send
activity from every PC to a central console, and have a security team or a service watching it. Some include decoy
files or fake credentials as one of their features. If your PC is managed by an employer with an EDR, that is the
tool that matters there, and you should follow your IT team's rules before adding anything.

ABA is for a single PC and the person using it:

- no kernel driver, no cloud account, nothing sent anywhere unless you set it up (see the [FAQ](FAQ.md#what-does-aba-send-over-the-internet));
- it decides on the PC itself, in a fraction of a second, and freezes the program instead of only reporting it;
- it's free and open source, so you can read exactly what it does.

What it gives up for that: it only sees what touches a bait, it can't stand up to malware that already has
administrator rights, and it can't see one process injecting code into another as it happens (that needs a kernel
driver). The README's [Honest limitations](../README.md#honest-limitations) lists all of it.

## ABA and canary tokens

Canary tokens (such as the free [canarytokens.org](https://canarytokens.org)) are fake credentials, links and
documents that send you an email when someone uses them. They're very good at one thing: telling you that something
was taken and is being used, even long after, from anywhere in the world.

ABA works at an earlier moment, on the PC itself, while the theft is happening:

| | Canary tokens | ABA |
|---|---|---|
| When you find out | When someone uses the stolen token, which can be days later | When a program opens a bait, about 0.1 s after the open |
| What happens to the stealer | Nothing on your PC | Frozen, cut off from the internet, killed if you choose |
| What you learn | That a token was used, and from where | Which program, what started it, what it read and sent |
| Works if the PC is offline or wiped later | Yes | Only while ABA runs on the PC |

They fit together, and ABA can use both: turn on canary tokens in setup and the fake AWS keys and the link in the
fake password list become real canarytokens.org tokens. If a stealer did get something out before it was frozen,
you still hear about it when someone tries to use it.

## When ABA is a good fit

- You use Windows Defender (or another antivirus) and want a second line for the case where it misses something.
- You run things from the internet that antivirus tends to flag or allow by exception: mods, cracks, cheats, tools
  from small developers.
- You keep browser sessions, wallets, Discord or Telegram on the PC and want to know at once if something goes after
  them.

## When it isn't

- As your only protection. Without an antivirus, nothing stops malware from running in the first place.
- On a PC that may already be infected. ABA doesn't scan or clean; use your antivirus or a reinstall for that.
- On a work PC managed by an EDR, unless your IT team says it's fine.
