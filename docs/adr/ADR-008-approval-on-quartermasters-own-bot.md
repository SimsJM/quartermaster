# ADR-008: Approvals come from Quartermaster's own Telegram bot; cards are never given to an agent

- **Status:** accepted
- **Date:** 2026-12-17
- **Supersedes:** [ADR-002](ADR-002-approval-in-the-agents-chat-via-mcp-elicitation.md)

## Context
Under ADR-002 the approval was an MCP elicitation answered in the agent's own chat. Quartermaster received only "the client said accept" and couldn't tell whether the owner tapped it: anything holding the agent's MCP token could answer its own prompt, and the end-to-end test did exactly that. The Telegram notice came only after the value was out. An approved `get_detail` for a card put the number, expiry and security code into the agent's context. And `/redact` matched card numbers, so a fill-token holder could confirm a guessed number in a couple of calls, with no approval.

A critique against Bitwarden Agent Access, Infisical Agent Vault, Gatehouse, Valt and OpenBao control groups ([prior art](../prior-art.md)) pointed at the pattern to borrow: a separate approver identity and single-use redemption (OpenBao).

## Decision
A Tap Detail, whether revealed or filled into a message, is released only after the owner taps **Approve** on a message from Quartermaster's own Telegram bot. The tap counts only if it comes from the owner's account (`notify.chat_id`), in their chat with the bot, for a request id Quartermaster made (random, single use, 2 minutes). No answer means no. The agent's chat can't approve anything. Cards are never given to an agent by `get_detail` or `/fill`, and are not matched by `/redact`; they are only for the checkout handover, to come.

- The bot is long-polled (outbound only; no new port). The request waits in a worker thread, so the server keeps serving.
- Every decision is logged: `approval` with outcome approved, denied, expired or ignored (a tap from someone else, or for an unknown or used request).
- `/redact` logs how many values it matched and takes at most 200 KB a call.
- The daily cap on Tap Details (3 per agent) is removed: it existed to limit a forgeable approval, and every release is now the owner's own tap.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** Quartermaster's own bot, authenticated by Telegram account, single-use request | The agent and its host can't approve; no new port | A second chat to answer; trusts Telegram's account identity; an email with a Tap Detail takes two taps (the sending tool's, then Quartermaster's) |
| Keep elicitation in the agent's chat | One tap, in context | Forgeable by any process with the agent's token |
| A Telegram group with the agent's bot and Quartermaster's bot | Approvals sit in the agent's thread | Untested; still Quartermaster's bot that counts. A possible next step |
| A passkey on the web page | Strongest proof of presence | Needs the page reachable from the phone and a WebAuthn flow with no JavaScript, which doesn't exist |

## Consequences
- **Good:** an approval can't be faked from the agent's host. A compromised agent host gets Open Details only, plus any Tap Detail the owner actually approves. No agent ever holds a card.
- **Bad / accepted costs:** no Tap Detail works until the bot is set up. Pending approvals live in memory: a restart drops them, and they fail closed. Whoever steals the bot token can read and swallow the bot's updates (but can't tap as the owner). With no cap, a hijacked agent can send many requests hoping for a careless tap.
- **Follow-ups:** the checkout handover; a `/lock` kill switch on the bot; a hash-chained log; Open Details defaulting to Tap.
