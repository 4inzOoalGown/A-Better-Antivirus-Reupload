# Shutting the thief's mailbox down

Most stealers send what they take to a Discord webhook or a Telegram bot.
The autopsy finds those addresses in the caught program's memory and file
(`internal/autopsy`, "Where it was sending"). This is what ABA does with
them, and why.

## Discord webhooks: "Shut down this webhook"

A Discord webhook's address holds its ID and its token, and Discord lets
anyone who holds the address delete the webhook, with no account ("Delete
Webhook with Token", answered 204). A deleted webhook can't be posted to
again: the thief stops receiving anything there, from every computer the
stealer runs on.

- **Only on your click**, after a question that says what happens. The app
  sends the address's number in the alert (`Act webhook-delete <alert> <n>`),
  never the address; `aba ioc webhook-delete` reads it from the alert's own
  file and checks it is exactly a Discord webhook's (`https`, one of
  Discord's own host names, no port, no query, `/api[/vN]/webhooks/<id>/<token>`).
- **One request**: `DELETE` to Discord's API for that webhook, nothing in
  it, no cookies, no account, no redirect followed, 20 s at most. Nothing of
  yours is sent anywhere.
- **What came of it is kept in the alert** (`takedowns`, written by the CLI
  only, never overwritten by the service): `deleted` (204), `already-gone`
  (404 "Unknown Webhook"), `failed` (no answer, a server error, 401: Discord
  refused the token ABA found, which may have been misread from memory,
  anything else: it may still work, "Try again"), `rate-limited` (429: not before the time
  Discord gave). A webhook that's gone isn't asked about again.
- **Not while the computer is cut off** after a catch (Strict's isolation
  lets only ABA's service out, for phone alerts): it says to reconnect first.
- **Antivirus engines**: a whole Discord webhook address written into a
  program makes several of them call it a Discord stealer. The API address
  is a slice of pieces joined at run time (`internal/takedown`: a constant
  expression would be folded into one literal by the compiler).
  `internal/config/avfp_test.go` checks the source, and
  `TestNoWebhookAddressInTheBuild` builds aba.exe and aba-app.exe for Windows
  and checks the programs themselves.
- **What the autopsy found must be whole**: a webhook's token cut where a
  piece of memory ended, or read short, is dropped when the whole one was
  found too, and the whole one is listed first (the button shuts that one
  down).

Tested against a fake Discord (Go tests: every answer, a timeout, nobody
listening; and in VMs, the real `aba.exe` / `aba` against a local HTTPS
server answering for `discord.com` through the hosts file and a lab CA:
`~/aba-vm-lab/app-extras/`). No real webhook was ever deleted in testing.

## Telegram bots: "Report this bot"

Only a bot's owner (through @BotFather) or Telegram can delete a bot. What
the bot API lets a token holder do doesn't help:

- `logOut` and `close` only keep a bot off Telegram's servers for ten
  minutes, then it works again;
- reading its messages (`getUpdates`) would mean reading other victims'
  stolen data, which isn't ABA's to read;
- anything else changes the thief's bot with the thief's key.

So ABA never calls the bot API. **Report this bot** (`aba ioc bot-report
<alert> <n>`) writes the email for Telegram's abuse desk (abuse@telegram.org):
the bot's ID (the number before the colon), its token as found in the
program, the program's SHA-256 and when it was seen, and nothing of yours.
You copy it and send it from your own email; ABA sends nothing. (Opening a
mail program from the app isn't done: the app runs as administrator, and so
would the mail program.)
