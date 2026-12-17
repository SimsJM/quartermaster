# ADR-001: A separate vault holds the secrets; agents ask it and never hold them

- **Status:** accepted; the approval part is superseded by [ADR-002](ADR-002-approval-in-the-agents-chat-via-mcp-elicitation.md), itself superseded by [ADR-008](ADR-008-approval-on-quartermasters-own-bot.md)
- **Date:** 2026-12-15

## Context
A personal assistant agent reads email, which anyone can write. A secret in its context, environment file, memory or logs could be read out or spent by a crafted message. The owner wants the agent to use personal details (a passport number, a number plate) and, later, to buy things, without those details living in the agent. Agent card products give an agent a scoped card, never the owner's own ([Ramp](https://docs.ramp.com/llms-guides/agent-cards.txt), [Mercury](https://support.mercury.com/hc/en-us/articles/51299754284948/)), and [Infisical Agent Vault](https://github.com/Infisical/agent-vault) runs as a credential proxy on a separate machine from its agents.

Two kinds of secret need different handling: a card is **used for** the owner and never needs to be seen; a passport number is **given to** a form.

## Decision
**Secrets live only in the vault, on its own host. Agents ask it to act; they never hold a card, and they get personal details one at a time, logged.**

- Tools: `list_details()` (names only) and `get_detail(name)`.
- Each Detail is **Open** (returned and logged) or **Tap** (returned only after the owner approves).
- A small write-only web page to add, replace and delete Details: a card shows only its last 4 digits, a value is never read back. Reachable from the owner's network only, behind a login.
- The web page and the agent tools listen on different ports. Agent hosts reach only the tools port, with a token.
- Its own host: outbound internet allowed; inbound only the tools port from agents and the page from the owner's network. Values readable by root only. The log records every request, approval and result, never a value.
- Plain MCP, so any agent can use it; the owner's bot and network in a settings file, not in code.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** separate vault, agents ask, never hold | A card never reaches an agent or a model; one place for every secret | A new host and service to run |
| Secrets in the agent's environment or memory | Least work | One crafted email can leak or spend them |
| The agent prepares, the owner pays | No risk | A tap to pay every time; doesn't cover personal details |
| A password manager as the store | Familiar | Still needs approval and filling built on top |
| Infisical Agent Vault for storage | Less to build | Built for HTTP credentials, not personal details or approval taps |

## Consequences
- **Good:** a tricked agent can at worst ask, and the owner sees each request. Other agents can use the same vault.
- **Bad / accepted costs:** a value returned by `get_detail` does enter the agent's context and its model provider (addressed by [ADR-006](ADR-006-placeholders-filled-at-the-point-of-sending.md)). Open Details reach the provider when used.
- **Follow-ups:** checkout, where the vault fills the card itself on a site the owner approved.
