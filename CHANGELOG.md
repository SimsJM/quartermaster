# Changelog

All notable changes to Quartermaster are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Quartermaster uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `deploy/checkout.sh` gets a host ready for checkout: a user for the till that can't read the Details, its own virtualenv with Playwright, and the settings. Checkout stays off until you turn it on.
- An encrypted link to the browser: `checkout.ca` names its certificate, and `ws` can be `wss://`.
- The till finds a pay button inside the payment provider's frame. New tests: that, card fields split over three frames, and a bank's 3-D Secure check.
- After you tap Pay, the bot tells you how it ended: paid, not paid, or check the shop and your bank.
- Scout can ask to press a button (`press` on `/ask`), such as "Add to basket".
- The web page shows a greyed-out example in each box, and draws the slash in a card's expiry as you type four digits.
- **Show** next to a sensitive box lets you check what you typed before you save it. A saved value still never comes back to the page.
- Each box says what it needs while you type, and turns red if you leave it wrong. A card's check digit is still checked on save.
- A **Contact** kind for your own name, email and phone: `{{contact.full_name}}`, `{{contact.email}}`, `{{contact.phone}}`.
- If a save fails, the error shows at the form, with the cursor in the box that was wrong. A usual name, such as `shopping-card`, is filled in for you, and number boxes open a phone's number keyboard.
- **Change a saved card, address, contact, passport or licence in its row**, without deleting it. The boxes start empty: type only what changed, and a blank box keeps what's saved. **Remove** empties an optional one. If anything is wrong, nothing is saved.
- The browser can fill in an address for you, in the address boxes only.

### Changed

- The web page tidies a name instead of refusing it: "My Card" is saved as `my-card`. The box now says what the name is for.
- The choice of what to add is a row of buttons, with Card, Address and Contact first. **Change password** moved from the bottom of the page to the top bar.
- A till that stops before asking you now answers `not paid`, not `handover`. It never had the card, so a retry can't charge twice.
- `/checkout` takes requests up to 5 MB, because a shop's stored state can be large.

### Security

- **A shop could get the card** by pointing the payment frame at its own page after your tap on Pay. The till now checks the frame's host at the moment it sets each value, where the page's own scripts can't interfere. 1.2.0 has this hole too. Checkout is off by default: don't turn it on there.
- Once the till starts to type the card, a stop is never reported as `not paid`: a shop's script can send the card without the click.

### Fixed

- The till also reads the payment provider's frame for subscriptions, and stops if the pay button shows another amount than the total.
- `/checkout` accepts only `engine: firefox`, and the browser must be Camoufox. In Chrome, a page's scripts can see what the till sets.
- The till notices more ways to say "subscription", such as "every 4 weeks", "/mo" and "renews".
- It reads a total that's on the line after the word "Total", and "To pay". If the pay button shows no price, it stops when the page shows a price above the total: some pages call a part of it "total".
- The till also spots another amount or currency on the pay button, without pennies or with "GBP" too, and "£1,250" no longer differs from "£1250".
- A declined payment with a "thank you" elsewhere on the page is no longer reported as paid. A bare "thank you" isn't a confirmation.
- A newsletter's "Subscribe to our offers" no longer stops a checkout. Buttons that pay by gift card or another wallet aren't pressed.
- A till that hangs is ended after 390 seconds, so it can't block later checkouts.
- "Thank you" words that were on the page before the click no longer count as a confirmation.
- A 3-D Secure frame no longer ends the wait: a bank often checks without asking you anything.
- A wrong `checkout.user` or `checkout.python` no longer blocks every later checkout until a restart.
- The answer always comes within the 7 minutes that Scout waits, and a slow Telegram doesn't hold it up.
- The bot's notices have no link previews.
- With `checkout.user` set, the till also leaves Quartermaster's group and root's extra groups.

## [1.2.0] - 2026-12-27

### Added

- **Checkout, off by default** ([ADR-013](docs/adr/ADR-013-checkout-a-till-scout-is-cut-off-from.md), [docs/checkout-spec.md](docs/checkout-spec.md)). `POST /checkout` takes a guest checkout that a browsing server hands over at the payment page, with its own token (`quartermaster token scout checkout`). `till.py`, a separate process, opens its own context in that browser and reads the shop, the provider, the total and the currency. You get one Pay or Deny on the bot. Only after Pay does the till get the card: it re-reads, unticks save-card boxes, types into a listed provider's frame and clicks Pay once. One checkout per task. It sets the card's values on the provider's fields without the keyboard, so a shop script that moves the focus catches nothing (the test shows that typing, and Playwright's `fill`, can be caught). It stops on two pay buttons, subscriptions, card fields outside a listed provider or on the shop's page, a changed total, or a hosted payment page. After the card is sent, anything but an explicit stop is reported as `handover`, never `not paid`, so a retry can't charge twice. `tests/test_till.py` runs it against Camoufox with Stripe in test mode.
- Quartermaster can ask you things for [Scout](https://github.com/SimsJM/scout), a browsing server, on the same bot: opening a page, or typing text into one. `quartermaster token scout ask` makes Scout's token, which can't reach the tools or a Detail ([ADR-012](docs/adr/ADR-012-ask-for-scout.md)).

### Fixed

- `setup.sh` builds the tools port's firewall rule from `allow_from` in `config.json`, so an address added there (Scout, a second agent) survives an update; before, every re-run rewrote the rule with only the address on its command line.

## [1.1.0] - 2026-12-22

### Added

- `examples/send_email.py`: a working sending tool for email, standard library only. It previews, asks the owner, has Quartermaster fill after the bot's tap, sends over SMTP and gives the agent only "sent" or "not sent". The end-to-end test drives it against a real server.

### Changed

- The self-test moved out of `quartermaster.py` into `tests/test_unit.py` (about 280 lines), so the deployed file is only the program. `quartermaster.py --test` is gone; run `python -I tests/test_unit.py quartermaster.py`.

## [1.0.1] - 2026-12-22

### Fixed

- `setup.sh` runs pip as `python -m pip`, so an update works when the virtualenv was created under another path and moved (its `pip` script points at the old path).

## [1.0.0] - 2026-12-22

Version 1: complete for its scope (Details kept apart from agents, filled into messages after the owner's tap, a kill switch and a tamper-evident log). Checkout, so an agent can pay with a stored card, is the next version.

### Added

- CI installs Quartermaster with `setup.sh` on a fresh machine, runs it again as an update, and checks that both services answer and an agent's token reaches MCP.
- `docs/sending-tools.md` says where a sending tool must run so the agent can't read its fill token, and how to check.
- A hash-chained log with an outside witness. Each line's `prev` is the SHA-256 of the line before; the latest hash is sent to a Gotify app (`witness` in config) at once after approvals, fills and locks, otherwise hourly. `quartermaster verify-log` checks the chain, and the witnessed hashes in a file if given. ([ADR-011](docs/adr/ADR-011-hash-chained-log-with-a-witness.md))
- A kill switch. Send `/lock` to Quartermaster's bot (or run `quartermaster lock`) and every MCP tool call is refused (agents stay connected, so they recover by themselves after unlocking), `/fill` and `/redact` get HTTP 423, and approvals waiting for a tap are denied, until `/unlock`. `/status` says which. The bot's `/` menu lists them. The lock survives a restart. ([ADR-009](docs/adr/ADR-009-kill-switch-on-the-bot.md))

### Changed

- The web page's card hint and the README say a card is kept for checkout, which isn't built yet, so nothing uses it today. The hint no longer advises on which card to use.
- The README warns that `setup.sh` replaces the host's firewall rules, so it belongs on a host of its own.
- `list_details` tells the agent that Tap Details and cards are only usable as placeholders, and the card hint on the web page no longer mentions a purpose (both were left from before ADR-010).
- A fill's approval now says the destination is the sending tool's claim ("Ada's sending tool says it goes to: …"), and no longer calls every fill "an email".
- Every `approval` log line names the agent, the Details and the destination, so each approval says what it was for.
- Bot messages no longer start with a "Quartermaster" heading; the bot's name already says who's talking.
- **Tap Details are never given to an agent.** `get_detail` returns Open Details only; for a Tap Detail it refuses and points the agent at the Placeholder, and nobody is asked. Its `purpose` argument is gone. The web page's Tap hint says so. ([ADR-010](docs/adr/ADR-010-tap-details-placeholder-only.md))

### Fixed

- Saves to `details.json` from the web page and the command line at the same moment can no longer lose one: each load-change-save holds a file lock.
- `verify-log` reports a half-written last line (a crash or a full disk) as incomplete, not as an edit.
- `quartermaster lock` and `unlock` on the command line are witnessed before the command returns; before, the process ended before the background send ran, leaving them unwitnessed for up to an hour.
- `setup.sh` installs `requirements.lock` on every run, so an update to it reaches an existing server, and runs `apt-get update` first, so a fresh container can install.
- If Telegram can't be reached, an approval is logged as `not sent` and nothing is shared; before, the fill failed with a bare HTTP 500 and no log line.

## [0.1.0] - 2026-12-17

First public release. Quartermaster has run for its author's own assistant since 2026-12-15.

### Added

- An MCP server over HTTPS with two tools, `list_details` and `get_detail(name, purpose)`, for any agent with a token, from listed addresses only.
- Details at two Levels: **Open** (given at once, logged) and **Tap** (released only after the owner taps Approve).
- Approval on Quartermaster's own Telegram bot: only the owner's account, on a random single-use request, within 2 minutes. No answer means no. Every outcome is logged. ([ADR-008](docs/adr/ADR-008-approval-on-quartermasters-own-bot.md))
- Placeholders: `POST /fill` and `POST /redact` behind a separate fill token, for sending tools. Fill is all or nothing, and a Tap fill names the recipients in the approval. ([ADR-006](docs/adr/ADR-006-placeholders-filled-at-the-point-of-sending.md))
- Kinds of Detail: card (Luhn-checked, always Tap, never given to an agent), passport, driving licence, address and free text, with expiry warnings.
- A write-only web page: add, replace, change Level, delete. No JavaScript, no external files, a strict Content Security Policy, light and dark. Password with lockout; a reset code sent by the bot.
- `details.json` encrypted with AES-GCM, the key in its own file. ([ADR-007](docs/adr/ADR-007-details-encrypted-at-rest-key-on-the-same-container.md))
- A command line: `set`, `rm`, `ls`, `token`, `password`, `ui-cert`, `encrypt`, `--test`.
- `deploy/setup.sh`: an idempotent install on Debian or Ubuntu with a pinned virtualenv, certificates, nftables rules and two systemd services.
