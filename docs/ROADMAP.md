# Roadmap

Quartermaster is alpha: it runs every day for one person and one or two agents. This is what's planned, roughly in order. Open an issue to discuss any of it.

## Done
- [x] Details with Open and Tap Levels, over MCP, for any agent with a token ([ADR-001](adr/ADR-001-separate-vault-agents-ask-never-hold.md))
- [x] A write-only web page with a password, lockout and reset by bot code ([ADR-003](adr/ADR-003-web-page-device-certificate-and-telegram-code.md), [ADR-005](adr/ADR-005-front-door-not-device-certificates.md))
- [x] Kinds of Detail: card, passport, driving licence, address, free text, each checked
- [x] Placeholders filled at the point of sending; Redact on read ([ADR-006](adr/ADR-006-placeholders-filled-at-the-point-of-sending.md))
- [x] Encrypted at rest ([ADR-007](adr/ADR-007-details-encrypted-at-rest-key-on-the-same-container.md))
- [x] Approval only on Quartermaster's own Telegram bot; cards never given to an agent ([ADR-008](adr/ADR-008-approval-on-quartermasters-own-bot.md))
- [x] Tap Details placeholder-only: never given to an agent ([ADR-010](adr/ADR-010-tap-details-placeholder-only.md))
- [x] A hash-chained log with an outside witness ([ADR-011](adr/ADR-011-hash-chained-log-with-a-witness.md))
- [x] A `/lock` kill switch on the bot ([ADR-009](adr/ADR-009-kill-switch-on-the-bot.md))

## Next
- [ ] **Checkout handover.** An agent with a browser takes a guest checkout to the till and pauses. Quartermaster checks the shop and the total against what the owner approved, fills the delivery address and card itself, and pays. 3-D Secure stays on the owner's phone. Fallback: the agent prepares, the owner pays.

## Later
- [ ] **Per-agent scoping,** when there is more than one agent: which agent may ask for which Detail.
- [ ] **Approvals in a Telegram group** shared with the agent's own bot, so they sit in the agent's thread (only Quartermaster's bot still counts).
- [ ] A key held off the host ([ADR-007](adr/ADR-007-details-encrypted-at-rest-key-on-the-same-container.md)'s follow-up)
- [ ] Redact encoded forms (base64, URL-encoded)
- [ ] Passkeys on the web page, once it has a hostname and a trusted certificate
- [ ] Other approval channels besides Telegram
- [ ] An independent security review before a 1.0
