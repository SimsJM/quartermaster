# Decisions (ADRs)

One record per design decision, from [the template](_template.md). Status: proposed → accepted → superseded or rejected. An accepted decision is superseded, never rewritten. The bar for an ADR: *would a reasonable person have chosen differently?* If not, it's a changelog entry.

These were written while building Quartermaster for one person's own assistant; the owner's hosts and accounts have been taken out of the published copies.

| ADR | Decision | Status |
|---|---|---|
| [ADR-001](ADR-001-separate-vault-agents-ask-never-hold.md) | A separate vault on its own host; agents ask it for one Detail at a time and never hold secrets; a write-only page for the owner | accepted (approval part superseded by ADR-002) |
| [ADR-002](ADR-002-approval-in-the-agents-chat-via-mcp-elicitation.md) | Approvals in the agent's own chat through MCP elicitation | superseded by ADR-008 |
| [ADR-003](ADR-003-web-page-device-certificate-and-telegram-code.md) | The web page opens only on enrolled devices, then a password; reset by a code from the bot | accepted (device part superseded by ADR-005) |
| [ADR-004](ADR-004-rename-to-quartermaster.md) | The product is called Quartermaster | accepted |
| [ADR-005](ADR-005-front-door-not-device-certificates.md) | The web page relies on the network's front door and a password, not device certificates | accepted |
| [ADR-006](ADR-006-placeholders-filled-at-the-point-of-sending.md) | Agents write Placeholders; the sending tool fills them after approval; reads come back redacted | accepted |
| [ADR-007](ADR-007-details-encrypted-at-rest-key-on-the-same-container.md) | `details.json` sealed with AES-GCM; the key in its own file on the same host, for now | accepted |
| [ADR-008](ADR-008-approval-on-quartermasters-own-bot.md) | Approval only on Quartermaster's own Telegram bot; cards never given to an agent | accepted |
| [ADR-009](ADR-009-kill-switch-on-the-bot.md) | A kill switch: /lock on the bot refuses every agent request until /unlock | accepted |
| [ADR-010](ADR-010-tap-details-placeholder-only.md) | Tap Details are never given to an agent: `get_detail` refuses them; they are only filled through Placeholders | accepted |
| [ADR-011](ADR-011-hash-chained-log-with-a-witness.md) | The log is hash-chained and its latest hash is sent to an outside witness (a Gotify app token: post, never delete); checked off the host | accepted |
| [ADR-012](ADR-012-ask-for-scout.md) | Quartermaster asks the person for Scout, a browsing server, with a token that can only ask | accepted |
| [ADR-013](ADR-013-checkout-a-till-scout-is-cut-off-from.md) | Checkout: the browsing server hands over and is cut off; Quartermaster's till reads the page, asks once, types the card into a listed provider's frame and pays once | accepted |
