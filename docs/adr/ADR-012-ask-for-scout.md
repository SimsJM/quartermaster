# ADR-012: Quartermaster asks the person for Scout, with a token that can only ask

- **Status:** accepted (2026-12-23)
- **Date:** 2026-12-21
- **Supersedes:** none

## Context
[Scout](https://github.com/SimsJM/scout) is a browsing server for the same agents. It needs the person's approval before an agent opens a page it wasn't shown, or types into one. A second bot would mean two places to approve things, and people approve carelessly when they're asked in too many places. Scout already defines a small HTTPS format for an outside approver (`docs/approver-spec.md`, version 1).

## Decision
`POST /ask` takes a request in Scout's format, shows it on Quartermaster's own bot and returns the person's answer: `once`, `always` or `no`.

- It has its own token (`quartermaster token scout ask`). That token can't reach the tools, `/fill` or `/redact`, and their tokens can't reach `/ask`.
- An answer goes back to Scout and releases nothing here. The code for `/ask` never reads a Detail.
- Quartermaster writes the message itself from the fields. It shows the full URL or exact text, makes hidden characters visible, labels the reason as the agent's own words and turns link previews off, because a preview visits the URL.
- At most 3 requests wait at once. More are answered `no`.
- While Quartermaster is locked, `/ask` gets 423, which Scout treats as no.
- The log has the agent, the action and the site, but never the URL or the text, because either could contain a value.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** `/ask` with its own token | One bot; the lock covers browsing too | Quartermaster gets a second job |
| A Telegram bot of Scout's own | Nothing to change here | Two bots; `/lock` wouldn't stop browsing approvals |
| Give Scout the bot's token | No new endpoint | Telegram gives each tap to one listener only, and Scout could approve Details |

## Consequences
- **Good:** one place for every tap, and one `/lock` for all of it.
- **Bad / accepted costs:** if Quartermaster is down, Scout can't get approvals, so it refuses. Whoever takes over Scout can put misleading requests on the bot.
- **Follow-ups:** `allow_from` must include Scout's address, and Scout must pin `cert.pem`.
