# ADR-002: Approvals happen in the agent's own chat, asked through MCP elicitation

- **Status:** superseded by [ADR-008](ADR-008-approval-on-quartermasters-own-bot.md) (2026-12-17)
- **Date:** 2026-12-15
- **Supersedes:** the approval part of [ADR-001](ADR-001-separate-vault-agents-ask-never-hold.md)

## Context
ADR-001 planned approvals on the vault's own Telegram bot. That costs a chat switch for every request. The agent framework in use (Hermes) supports MCP elicitation: a server can ask the user mid-call, the gateway shows it in the chat as Approve / Deny buttons, the model can't answer it, and anything but an explicit accept fails closed.

## Decision
The vault asks for approval itself, through MCP elicitation, during the tool call. It writes the question from what it will do, not from the agent's words; it acts only on `accept`; one approval covers one call; at most 3 Tap reveals a day; a one-way Telegram notice follows each reveal.

**What this trusts:** the vault can't tell the agent framework from any other program holding the agent's MCP token. Whatever can read that token can answer its own approval. A *tricked model* can't fake the tap, but *code on the agent's host* can.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** elicitation in the agent's chat | No chat switch; fails closed | Trusts everything on the agent's host |
| The vault's own Telegram bot (ADR-001) | The vault verifies the tap itself | A chat switch per request |
| The framework's "untrusted tool" prompt | No vault code | Offers "always allow"; shows raw arguments |
| An authenticator code typed into the agent's chat | The agent can't generate it | The owner approves the agent's description, not the vault's |

## Consequences
- The daily cap and the after-the-fact notice were the only backstops against a compromised agent host.
- **Why it was superseded:** a critique on 2026-12-17 showed the gap was real (the end-to-end test answered its own prompt) and that the cost of a second chat was smaller than the cost of an approval any local process could forge. See ADR-008.
