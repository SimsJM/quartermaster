# ADR-006: Agents use Details through Placeholders, filled at the point of sending

- **Status:** accepted (after a live test, 2026-12-17)
- **Date:** 2026-12-16

## Context
ADR-001 says agents ask and never hold. But `get_detail` returned the value into the agent's conversation, and from there it is stored: the agent framework keeps every chat, tool results included, in a full-text index; the model provider sees it; the agent could write it anywhere. Once fetched, a value was held after all. Two more gaps: the approval said only "Share your passport?", not where it would go; and a sent email or a quoted reply handed the value back the next time the agent read mail.

A scan of open-source agent secret tools ([prior art](../prior-art.md)) found EnigmAgent doing `{{placeholder}}` substitution bound to a domain, and PrivAiTe, sealkeep and Passhold redacting values on the way back; none paired Placeholders with per-request approval for personal details.

## Decision
To put a Detail into a message, an agent writes a Placeholder (`{{name}}` or `{{name.field}}`), never the value. The agent's sending tool shows the Placeholders, their Levels and the recipients in its own approval step, and only then asks Quartermaster to fill them, straight into the outgoing message. Everything the agent reads back goes through Redact first. `get_detail` stays for when the agent must see a value; a Tap Detail then needs a `purpose`, shown in the approval with a warning that the value stays in the chat's history.

- `POST /fill {texts, to, preview}` and `POST /redact {texts}` on the tools port, behind a **separate fill token** held by the sending tool's process, not the model. The MCP token can't fill; the fill token can't use the MCP tools.
- Fill is all or nothing. Unknown names, unknown fields and cards are refused before anything is asked. The log records Detail, Level and recipients, never a value.
- Redact covers plain Details whole and the secret fields of structured ones, ignoring spaces, dashes and case, for values of 5 characters or more.
- A sending tool that can't reach Quartermaster fails closed: nothing is sent.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** Placeholders filled by the sending tool after approval; Redact on read | The value never enters the model's context, the chat history or the provider | Only works in tools you control |
| Quartermaster sends the email itself | The value never leaves the vault except to the mail provider | Gives the vault mail credentials: a second place holding them |
| Keep `get_detail`, tell the agent not to save values | No work | Doesn't stop chat history, the provider or a tricked agent |
| Bind each Detail to allowed destinations (EnigmAgent) | Stronger than a prompt | A list per Detail to maintain; revisit for checkout |

## Consequences
- **Good:** for email, "agents never hold" is true: the passport number is in the sent email and nowhere in the agent's world. A sent copy or quoted reply reads back as `{{passport.number}}`.
- **Bad / accepted costs:** third-party tools (a calendar server, say) can't fill Placeholders without a wrapper. Redact misses encoded copies (base64, URL-encoded) and values under 5 characters. The mail provider's Sent folder holds the value, as any sent email does.
