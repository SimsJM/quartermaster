<p align="center">
  <img src="docs/img/logo-mark.svg" alt="" width="72" height="72">
</p>

<h1 align="center">Quartermaster</h1>

<p align="center"><strong>Your agents ask. You approve. They never hold the secret.</strong></p>

<p align="center">
  <a href="https://github.com/SimsJM/quartermaster/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/SimsJM/quartermaster/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-blue"></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-blue">
  <img alt="MCP 2026-07-28" src="https://img.shields.io/badge/MCP-2026--07--28-blue">
  <img alt="Version 1.2.0" src="https://img.shields.io/badge/version-1.2.0-blue">
</p>

Quartermaster is a small, self-hosted vault for the personal data your AI agents need but shouldn't keep: a passport number, a driving licence, an address, a number plate, a payment card. It runs on its own host, apart from the agents. Each **Detail** is **Open** (an agent may read it, logged) or **Tap** (an agent never sees it). Every request and decision is logged, never the value.

To use a Tap Detail, an agent never sees the value. It writes a **Placeholder** such as `{{passport.number}}` in a draft, and the agent's sending tool asks Quartermaster to fill it in at the moment the message leaves, after you tap **Approve** on a message from Quartermaster's own Telegram bot. The agent's chat can't approve anything. Mail the agent reads back comes through **Redact**, so a sent copy or a quoted reply shows the Placeholder again, not the value.

<p align="center">
  <img src="docs/img/details-light.png" alt="The web page: five Details (a driving licence, an address, a passport, a number plate and a card), each with its Level, and the Add form below. No value is ever shown." width="760">
</p>

> **Status: 1.2.** Complete for what it sets out to do, and running every day for its author's own assistant, with one person and one or two agents. It has not had an independent security review. Checkout (paying with a stored card) is new in 1.2, off by default and tested only against test shops: it needs a browsing server that hands over at the payment page, such as [Scout](https://github.com/SimsJM/scout), whose side isn't built yet. Read [SECURITY.md](SECURITY.md), including its known limits, before you put anything real in it.

## Contents

- [Why I built it](#why-i-built-it)
- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [Set up the Telegram bot](#set-up-the-telegram-bot)
- [Add Details](#add-details)
- [Connect an agent](#connect-an-agent)
- [Placeholders for sending tools](#placeholders-for-sending-tools)
- [Configuration](#configuration)
- [Operations](#operations)
- [Security](#security)
- [Development](#development)
- [Roadmap](#roadmap)
- [Contributing](#contributing)
- [Licence](#licence)

## Why I built it

I run a personal assistant agent, Ada. She reads my email, keeps my calendar and writes on my behalf. More and more of what I ask her to do needs a detail of mine: my passport number for a hotel booking, my number plate for a car park, my address for a delivery. Sooner or later I'll want her to buy things too. Today I ask an AI shopping assistant to find a gift, pick one of its options and pay at checkout myself. I'd like Ada to go all the way to paying, without me typing my card in and without her ever holding it.

The obvious fix was to give her the details, and I didn't like it. Anything an agent sees ends up in its chat history, its memory and the model provider's logs. Ada also reads email, and anyone in the world can write that. One well-crafted message could get her to read a value back out, or send it somewhere I'd never approve.

So I wanted three things:

- **The details live somewhere no agent lives.** Agents ask for a detail and never keep one.
- **I approve, and only I can approve.** The tap has to come from me. Not from the agent, and not from anything else running on its host.
- **Most of the time the agent never sees the value at all.** It writes `{{passport.number}}`, and the value is filled in at the moment the email leaves.

I looked at what exists ([prior art](docs/prior-art.md)). Bitwarden's Agent Access SDK, Infisical Agent Vault, mcp-warden and similar tools protect API keys and logins: they inject a credential into a process or hand it to the agent. Tools for personal details hand the value to the model. None fit a passport number that has to appear in an email to a hotel, approved by a person the agent can't impersonate.

So I built Quartermaster, for myself first. It's small on purpose: one Python file that you can read in an afternoon. The [decision records](docs/adr/) show how it got here, including where I got it wrong. The first version let the agent's own chat approve requests, and a critique showed that anything holding the agent's token could approve itself ([ADR-008](docs/adr/ADR-008-approval-on-quartermasters-own-bot.md)).

## Features

- **Agents ask, never hold.** Quartermaster runs on its own host. Agents reach it over HTTPS with a per-agent token, from listed addresses only.
- **Tap Details never reach an agent.** `get_detail` refuses them; they are only filled in through Placeholders. See [ADR-010](docs/adr/ADR-010-tap-details-placeholder-only.md).
- **Approval only you can give.** A Tap Detail is filled in only when you tap **Approve** on a message from Quartermaster's own Telegram bot, from your own account, for that request. Each request id is random, works once and expires after 2 minutes. No answer means no. See [ADR-008](docs/adr/ADR-008-approval-on-quartermasters-own-bot.md).
- **The approval says who, what and where.** "Ada wants to fill in your passport. Ada's sending tool says it goes to: bookings@hotel.example. Ada won't see the values." It names the agent and the Detail, and quotes the destination as the sending tool's claim.
- **Placeholders.** An agent writes `{{passport.number}}` and its sending tool fills it in after you approve, so the value never enters the model's context, chat history or provider. For a Tap Detail, the approval names the recipients. See [ADR-006](docs/adr/ADR-006-placeholders-filled-at-the-point-of-sending.md).
- **Redact.** Text the agent is about to read (mail, for instance) comes back with stored values turned into their Placeholders, ignoring spaces, dashes and case.
- **A kill switch.** Send **/lock** to the bot and every agent request is refused, and anything waiting for approval is denied, until you send **/unlock**. It survives a restart. See [ADR-009](docs/adr/ADR-009-kill-switch-on-the-bot.md).
- **Cards never go to an agent.** A card is never returned by `get_detail` or filled into a message. It is only typed into a listed payment provider's frame at checkout, by Quartermaster's own till, after you tap **Pay**.
- **Checkout, off by default.** A browsing server such as Scout takes a guest checkout to the payment page and hands it over. Quartermaster's till reads the shop, the provider and the total itself, asks you once, then types the card and presses Pay once. It stops and hands back to you at anything odd: two pay buttons, a subscription, a card field outside a listed provider, or a total that changes after your tap. See [docs/checkout-spec.md](docs/checkout-spec.md) and [ADR-013](docs/adr/ADR-013-checkout-a-till-scout-is-cut-off-from.md).
- **Kinds of Detail.** Card (number checked with Luhn, expiry, security code), passport, driving licence, address and free text, each checked as you type it, with expiry warnings.
- **Write-only web page.** Add, replace, change Level or delete. A value goes in and never comes back out to a screen. No JavaScript, no external files, a strict Content Security Policy, light and dark.
- **Encrypted at rest.** `details.json` is sealed with AES-GCM; the key lives in its own file. See [ADR-007](docs/adr/ADR-007-details-encrypted-at-rest-key-on-the-same-container.md).
- **A log of everything, without values, that can't be quietly rewritten.** One JSON line per request, approval, refusal, fill and change. Each line carries the hash of the one before, and the latest hash is sent to a witness (a Gotify app) that Quartermaster can post to but not delete from. See [ADR-011](docs/adr/ADR-011-hash-chained-log-with-a-witness.md).
- **Small.** One Python file you can read in an afternoon, built on the official MCP SDK, Starlette, Uvicorn and `cryptography`.

## How it works

```mermaid
sequenceDiagram
    actor You
    participant Agent as Agent (model)
    participant Tool as Agent's sending tool
    participant QM as Quartermaster
    participant Bot as Quartermaster's Telegram bot

    Agent->>Tool: draft "Passport: {{passport.number}}" to hotel@example.com
    Tool->>QM: POST /fill (preview): which Details, which Levels?
    QM-->>Tool: {{passport.number}} is Tap
    Tool->>You: (in the agent's chat) Send this email? It will include {{passport.number}}
    You->>Tool: Approve the email
    Tool->>QM: POST /fill: texts, to=hotel@example.com
    QM->>Bot: Ada wants to fill in your passport; Ada's tool says it goes to hotel@example.com
    Bot->>You: Approve / Deny
    You->>Bot: Approve (only your account counts)
    QM-->>Tool: the filled text
    Tool->>Tool: send, then delete the draft
    Note over Agent: The model only ever saw {{passport.number}}
```

An agent can read an **Open** Detail with `get_detail(name)`. A Tap Detail or a card is never returned: the call is refused and points the agent at the Placeholder.

## Requirements

- A dedicated Debian 12+ or Ubuntu 24.04+ host: an LXC container or a small VM. Quartermaster must not share a host with your agents.
- Python 3.12+, `openssl` and `nftables` (the setup script installs them).
- An agent that speaks MCP over streamable HTTP and can send a bearer token and pin a self-signed certificate.
- A Telegram account and a bot of your own, for approvals.

## Install

On the Quartermaster host, as root:

```bash
git clone https://github.com/SimsJM/quartermaster.git /root/quartermaster-src
cp /root/quartermaster-src/quartermaster.py /root/quartermaster-src/requirements.lock /root/
sh /root/quartermaster-src/deploy/setup.sh <agent IP> <your subnet for the web page>
# e.g. sh setup.sh 192.168.1.20 192.168.1.0/24
```

> **Use a host of its own.** `setup.sh` replaces the host's firewall rules (`flush ruleset` in `/etc/nftables.conf`), so any rules already there are gone. Run it on a container or VM that does nothing else.

`setup.sh` is idempotent. It creates a virtualenv in `/opt/quartermaster` pinned to `requirements.lock`, installs the `quartermaster` command, makes a self-signed certificate for the tools port and the web page's own certificate, writes nftables rules (the tools port 8443 from the agent's IP only, the web page 8444 from your subnet only) and starts two systemd services: `quartermaster` (MCP and the Placeholder endpoints) and `quartermaster-ui` (the web page). Re-run it to update: it keeps the certificates, the Details and the config.

Set the web page password, then open `https://<host>:8444`:

```bash
quartermaster password
```

## Set up the Telegram bot

Tap Details are refused until the bot is set, because it is the only approval channel.

1. In Telegram, message [@BotFather](https://t.me/BotFather), send `/newbot` and copy the token.
2. Open your new bot and press **Start**, so it may message you.
3. Find your numeric Telegram user id (for example with [@userinfobot](https://t.me/userinfobot)).
4. Put both in `/etc/quartermaster/config.json` (root, mode 600):

   ```json
   "notify": {"bot_token": "123456:ABC…", "chat_id": "123456789"}
   ```

No restart is needed: Quartermaster reads the config on every request, and the approval listener picks up the bot within seconds. Only taps and commands from that user id, in your own chat with the bot, count.

The bot also takes three commands, listed in its `/` menu:

| Command | What it does |
|---|---|
| `/lock` | Every tool call and every `/fill`, `/redact` or `/ask` is refused, and anything waiting for approval is denied, until you unlock. Agents stay connected, so they pick up again by themselves after `/unlock`. Survives a restart. |
| `/unlock` | Allow agents again. Tap Details still need your Approve. |
| `/status` | Locked or open. |

Root can do the same with `quartermaster lock` and `quartermaster unlock`.

## Add Details

Use the web page, or the command line for a free-text Detail (the value is read from stdin and never echoed):

```bash
quartermaster set plate open          # type the value, then Ctrl-D
quartermaster ls                      # names, Levels and safe summaries; never values
quartermaster rm plate
```

Choose a **Level** per Detail: **Open** is given to an agent at once; **Tap** needs your approval each time. Cards are always Tap and are never given to an agent.

## Connect an agent

Mint a token for the agent and put it straight into the agent's environment; it's shown once and only its hash is stored. A new token for the same agent replaces the old one at once.

```bash
quartermaster token ada        # the agent's MCP token
quartermaster token ada fill   # the fill token for its sending tool (see below)
```

Then point the agent's MCP client at the tools port, pinning the certificate from `/etc/quartermaster/cert.pem`:

```yaml
quartermaster:
  url: https://192.168.1.30:8443/mcp
  headers:
    Authorization: "Bearer ${QUARTERMASTER_TOKEN}"
  ssl_verify: /path/to/quartermaster-cert.pem
```

The agent gets two tools:

| Tool | What it does |
|---|---|
| `list_details()` | Names, Levels, kinds and each Detail's Placeholders. Never values. |
| `get_detail(name)` | An Open Detail's value into the conversation. Tap Details are refused, pointing at their Placeholder. Cards are refused. |

To add an agent (or Scout) on another address, add its IP to `allow_from` in `config.json` and re-run `setup.sh`: the firewall rule for the tools port is built from `allow_from`.

## Placeholders for sending tools

A sending tool is code you run alongside the agent (an email server, a form filler), not the model. It holds the agent's **fill token**, which works only on these two endpoints, while the MCP token can't use them. Keep the fill token out of anything the model can read.

**`POST /fill`** with `{"texts": [...], "to": "...", "preview": true|false}`

- `preview: true` checks every Placeholder and returns `{"details": [{"placeholder": "{{passport.number}}", "level": "tap"}, …]}` without filling or asking anything. Show this list, and the recipients, in your own approval step.
- `preview: false` fills them all or none. If any is Tap, Quartermaster first asks you on the bot, naming `to`; the request waits for your answer. Returns `{"details": [...], "texts": [...]}`.
- Refused (HTTP 400 with `{"error": …}`): an unknown Detail or field, a card, a missing `to`, or your Deny.

**`POST /redact`** with `{"texts": [...]}` returns the same texts with any stored value turned back into its Placeholder. Values of fewer than 5 characters and cards are not matched.

Placeholders are `{{name}}` for a free-text Detail and `{{name.field}}` for a structured one (`{{home-address}}` alone joins the fields). [docs/sending-tools.md](docs/sending-tools.md) says how to write one and where it must run; [examples/send_email.py](examples/send_email.py) is a working one for email over SMTP.

## Configuration

`/etc/quartermaster/config.json`, root and mode 600. `setup.sh` writes the first version; tokens and the password are added by the commands above.

| Key | Meaning |
|---|---|
| `host`, `port` | The address agents use, and the tools port (default 8443). |
| `allow_from` | Agent IPs allowed on the tools port. |
| `agents` | SHA-256 of each MCP token → agent name. |
| `fillers` | SHA-256 of each fill token → agent name. |
| `askers` | SHA-256 of Scout's ask token → its name. |
| `checkers` | SHA-256 of Scout's checkout token → its name. |
| `checkout` | Checkout settings: `enabled` (default `false`), `browsers` (`host:port`), `providers`, `python`, `till`, `user`. See [docs/checkout-spec.md](docs/checkout-spec.md). |
| `notify.bot_token`, `notify.chat_id` | Quartermaster's own Telegram bot, and your user id. |
| `witness.url`, `witness.token` | Optional: a [Gotify](https://gotify.net) server and an **app** token (it can post, not delete), where the log's latest hash is sent. |
| `ui_port`, `ui_allow_from` | The web page's port (default 8444) and the subnets allowed to reach it. |
| `ui.password`, `ui.session_key` | The web page's scrypt password hash and session key. |
| `cert`, `key`, `ui_cert`, `ui_key` | Certificate paths. |

Other files: `details.json` (the Details, AES-GCM sealed), `details.key` (its key), `locked` (present while locked), and the log `/var/log/quartermaster.log`.

## Operations

- **Update:** copy the new `quartermaster.py` and `requirements.lock` to `/root` and re-run `setup.sh` with the same arguments.
- **Backups:** there are none by design. If you back the host up, keep `details.key` and `details.json` apart. Lose `details.key` and the Details are gone: re-enter them from your documents.
- **The log:** `/var/log/quartermaster.log`, one JSON line per event: `listed`, `revealed`, `declined`, `approval` (approved, denied, expired, ignored, locked), `lock`, `unlock`, `command` (ignored), `filled`, `redacted`, `refused`, `set`, `removed`, `token`. It never holds a value; the code refuses to log one. Each line's `prev` is the SHA-256 of the line before it.
- **The log's witness:** in Gotify, create an application (priority 0, so it never pings you) and put its URL and token under `witness` in `config.json`. Quartermaster sends the log's latest hash there at once after approvals, fills and locks, and otherwise hourly if it changed.
- **Check the log:** on a machine **other than** the Quartermaster host (root there is who the check is about), copy the log over, fetch the newest message from the witness app with a Gotify client token, and run `QUARTERMASTER_LOG=./quartermaster.log python quartermaster.py verify-log heads.txt`. It reports `OK` or where the chain breaks. Each hash covers every line before it, so the newest witnessed hash alone checks the whole log up to that point. Lines written after the newest witnessed hash can still be removed unnoticed; that window is at most an hour, and seconds for approvals and fills.
- **Web page password:** `quartermaster password` sets it and ends every session. **Forgot password?** on the page sends a 6-digit code through the bot.
- **The web page's certificate:** `quartermaster ui-cert` (run by setup) renews it within 30 days of expiry; trust it again on each device.

## Security

The threat model, what's protected, the known limits and how to report a problem are in [SECURITY.md](SECURITY.md). In short: Quartermaster is built against a prompt-injected agent and a compromised agent host. It is not built to resist root on its own host, and it trusts Telegram's account identity for approvals.

## Development

```bash
git clone https://github.com/SimsJM/quartermaster.git && cd quartermaster
python3 -m venv .venv && .venv/bin/pip install -r requirements.lock
.venv/bin/python -I tests/test_unit.py quartermaster.py   # the logic, Telegram faked
.venv/bin/python -I tests/test_e2e.py quartermaster.py    # MCP and Placeholders over real HTTPS
.venv/bin/python -I tests/test_till.py till.py            # the till, Camoufox and Stripe test mode (skips without them)
.venv/bin/python -I tests/test_ui.py quartermaster.py     # the web page over real HTTPS
```

The two round-trip tests start the server in-process with a throwaway config and a self-signed certificate, and fake Telegram. They need `openssl` on `PATH`. CI runs all three on every push.

Why it is built the way it is: [docs/adr/](docs/adr/). The words used in code and UI: [GLOSSARY.md](GLOSSARY.md).

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md). Next: checkout on real shops. That needs Scout's side of the hand-over, then filling the delivery address, payment pages hosted by the provider, and pay buttons inside frames.

## Contributing

Bug reports, fixes and docs are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, don't open an issue: see [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE).
