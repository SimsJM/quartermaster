# Security policy

## Report a vulnerability

Report security problems privately, not in a public issue. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability** (or go to <https://github.com/SimsJM/quartermaster/security/advisories/new>).

Say what you found, how to reproduce it and which version it affects. You'll get a reply, and we'll agree a fix and a disclosure date with you.

## Threat model

Quartermaster is built for one person and a few agents on a home network.

**Defended against:**

- **A prompt-injected agent.** An email or web page tricks the agent into asking for a Detail, or into sending one somewhere. Tap Details are never given to an agent, only filled into a message after your tap on Quartermaster's own bot, and the approval names the agent, the Detail and the recipients. Cards are never given to an agent.
- **A compromised agent host.** Something else running beside the agent reads its tokens or impersonates it. It can't approve: only a tap from your Telegram account, on a request id Quartermaster made, releases a Tap Detail. It gets Open Details, which you chose to make available without approval.
- **A copied `details.json`.** It is sealed with AES-GCM; without `details.key` it is useless, and tampering is detected.
- **Values leaking through output.** Values are never logged (the code refuses), never put in the web page's HTML, and never returned by `list_details` or `ls`.

**Not defended against:**

- **Root on the Quartermaster host,** or on the hypervisor under it. Root can read `details.key` and `details.json` together.
- **A compromised Telegram account** or Telegram itself. Approvals trust Telegram's account identity.
- **You approving something you didn't read.** There is no daily cap: every release is your own tap.

## Known limits

These are open, and listed so you can judge them. Fixes are on the [roadmap](docs/ROADMAP.md).

- **The destination in an approval is the sending tool's claim.** "Ada's sending tool says it goes to: …" is what that tool told Quartermaster, and the filled text goes back to that tool to send. A compromised agent host can claim one address and send elsewhere; your tap is still needed, so read the request before approving. Checkout is designed so Quartermaster does the final step itself.
- **Open Details have no approval at all.** Anything holding the agent's MCP token gets them. Make a Detail Open only if that's acceptable.
- **An Open Detail given by `get_detail` stays where the agent puts it:** in its context, its chat history, its provider. Make a Detail Tap if that matters; Tap Details are never returned ([ADR-010](docs/adr/ADR-010-tap-details-placeholder-only.md)).
- **The log is tamper-evident only up to its newest witnessed hash** ([ADR-011](docs/adr/ADR-011-hash-chained-log-with-a-witness.md)). Without a witness configured, the chain catches edits but root can recompute it. Lines after the newest witnessed hash (at most an hour, seconds for approvals) can be removed unnoticed. Check the log on another machine, never on the Quartermaster host.
- **No per-agent scoping.** Every agent with a token can see and ask for every Detail.
- **No leases.** Tokens don't expire; you revoke one by minting a new token for that agent. In an incident, send /lock to the bot first ([ADR-009](docs/adr/ADR-009-kill-switch-on-the-bot.md)).
- **Redact matches plain and spaced forms only,** not base64 or URL-encoded copies, and not values under 5 characters. It never matches cards.
- **Scout's requests are Scout's claim.** Quartermaster shows what Scout sends, and can't check that Scout then does only that. A stolen ask token could send you up to 3 misleading requests at a time, but your answers release nothing from Quartermaster.
- **Checkout trusts what the shop's page shows.** The till reads the total from the page, and a dishonest page can show one figure and charge another. 3-D Secure would catch that, but banks often let a payment through without asking ("frictionless"). Then your tap on Pay is the only check.
- **The card passes through the browser.** The till types it into the payment provider's frame in the task's browser. The browsing server must be cut off from that browser at the till (docs/checkout-spec.md, step 5), and the browser should be thrown away after the task.
- **A shop you approve can send the payment itself.** Once the card is in the provider's frame, the shop's own script can submit it before the till clicks, for an amount the page didn't show. The till reports anything that goes wrong from that moment as "may have been paid".
- **The card's values cross the network to the browser.** Use a `wss://` address, as Scout's browser process gives. With plain `ws://` they cross unencrypted.
- **The till runs as Quartermaster's user** unless `checkout.user` names another. `deploy/checkout.sh` makes one that can't read `/etc/quartermaster`, so a till taken over by a hostile page can't read the other Details.
- **A Pay you approved yourself is an authorised payment.** If a shop takes the wrong amount, disputing it may be harder than disputing a payment you never approved.
- **Pending approvals live in memory.** A restart drops them, and they fail closed.
- **The web page relies on your network** (`ui_allow_from`) plus a password. Put it behind a VPN such as Tailscale if your network isn't trusted ([ADR-005](docs/adr/ADR-005-front-door-not-device-certificates.md)).
- **The web page's lockout is shared.** After 5 wrong passwords the page refuses everyone for 15 minutes, so anything on an allowed network can keep the owner locked out by guessing wrong. It's a nuisance, not a leak, and another reason to keep the page behind a VPN.
- **Self-signed certificates.** Agents must pin `cert.pem`; the web page's certificate must be trusted on each device.

## In scope

- Any way to get a Tap Detail or any card field into an agent's context, or filled into a message without your tap on the bot.
- Any way to get anything from Quartermaster while it is locked, or to lock or unlock it without your Telegram account or root.
- Any way to make a value appear in the log, the web page, `list_details`, `ls` or an error message.
- Using the MCP token on `/fill` or `/redact`, the fill token on the MCP tools, or Scout's ask token on anything but `/ask`.
- Bypassing the address allow-lists, the web page's login, its same-site checks or its lockout.
- Reading or altering `details.json` without `details.key`.

Out of scope: attacks that need root on the Quartermaster host, a compromised Telegram account, or vulnerabilities in the MCP SDK or Telegram themselves.

## Supported versions

Only the latest release gets security fixes.
