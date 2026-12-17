# Prior art: open-source tools that let agents use sensitive data without holding it

A web scan on 2026-12-16 (primary pages where possible). *Unverified* marks rows taken from search results only. Informs [ADR-006](adr/ADR-006-placeholders-filled-at-the-point-of-sending.md).

| Project | Licence | Protects | Model sees value? | Per-request approval? | Status | URL |
|---|---|---|---|---|---|---|
| mcp-warden | Apache-2.0 core | Developer credentials | No (broker runs the call) | Yes: dialog, notification or Telegram; `/lock` kill switch; hash-chained audit log | v0.6.2 | https://github.com/ermoluk/mcp-warden |
| personal-vault | MIT | Personal details (identity, passport, address) | Yes | Tiered: sensitive needs approval | v0.1.0, Feb 2026 | https://pkg.go.dev/github.com/lovincyrus/personal-vault |
| Safehold | MIT | Identity documents | Yes | Yes, shows the agent's purpose | npm 1.2.0 | https://cdn.jsdelivr.net/npm/safehold@1.2.0/README.md |
| EnigmAgent | unconfirmed | Keys, logins, ID numbers | No: `{{placeholder}}` filled, each secret bound to one domain | No | repo 404 on fetch (*unverified*) | https://github.com/Agnuxo1/EnigmAgent |
| Passhold | GPL-3.0+ | Passwords, cards, addresses, API keys | Mostly no (injected, output scrubbed incl. encoded forms) | Yes, per use or session, scoped and time-boxed | agents 0.7.2 | https://github.com/keyrook/passhold |
| sealkeep | MIT | API keys | No; output redacted incl. encoded forms | No | unknown | https://github.com/munhq/sealkeep |
| devboy-tools | unchecked | Provider tokens | No | Yes: never / session / per-call, shows the agent's reason, 5-minute expiry | active | https://github.com/meteora-pro/devboy-tools |
| Infisical agent-vault | MIT | API credentials via proxy | No | No | deprecated by its own README | https://github.com/Infisical/agent-vault |
| Bitwarden Agent Access SDK | Apache-2.0 | Vault credentials | Injected as env vars | Yes, via CLI | alpha since Mar 2026 | https://github.com/bitwarden/agent-access |
| PrivAiTe | BSD-3 | PII in prompts | No (placeholders round-trip) | No | v0.8.5 | https://github.com/crp4222/PrivAiTe |
| HashiCorp vault-mcp-server | unconfirmed | Vault secrets | Yes (docs warn) | No | experimental | https://github.com/hashicorp/vault-mcp-server |
| AP2 (Google, to FIDO) | Apache-2.0 | Payments, signed mandates | No (tokens) | Yes, user-signed mandate | spec + SDK | https://github.com/google-agentic-commerce/AP2 |
| ACP (OpenAI / Stripe) | Apache-2.0 | Payments, scoped tokens | No | At checkout | beta spec, Apr 2026 | https://github.com/agentic-commerce-protocol/agentic-commerce-protocol |

**Verdict:** no project found combines personal details, Placeholders that keep the value out of the model, per-request approval the agent can't forge, and self-hosting for one person. Closest: mcp-warden (same mechanics, developer credentials only), personal-vault and Safehold (same data, but hand the value to the model), EnigmAgent (placeholders with domain binding, no approval).

**Ideas worth taking:** domain-bound details (EnigmAgent); redacting encoded forms (sealkeep, Passhold); a `/lock` kill switch from Telegram and a hash-chained log (mcp-warden); once / session choices with a short expiry (devboy-tools).

## Update, 2026-12-17: the critique

A second pass compared Quartermaster with **Bitwarden Agent Access SDK**, **Infisical Agent Vault**, **Gatehouse** (AGPL; leases as the access window, a kill switch), **Valt** (seen only in a directory listing) and **OpenBao control groups** (a separate approver identity, single-use redemption; in OpenBao's newer docs and an RFC, possibly not in a stable release yet). Its top finding, that an agent could approve its own request through in-chat elicitation, led to [ADR-008](adr/ADR-008-approval-on-quartermasters-own-bot.md). Still to borrow: leases and a kill switch (Gatehouse, mcp-warden), a hash-chained log (mcp-warden, strongroom), and binding a Detail to a destination (EnigmAgent) for checkout.
