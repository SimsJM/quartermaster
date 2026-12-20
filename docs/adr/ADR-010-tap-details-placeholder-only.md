# ADR-010: Tap Details are never given to an agent; they are only filled through Placeholders

- **Status:** accepted
- **Date:** 2026-12-20
- **Supersedes:** the `get_detail` exception in [ADR-006](ADR-006-placeholders-filled-at-the-point-of-sending.md)

## Context
ADR-006 kept `get_detail` as an exception "for when the agent must see a value": after the owner approved on the bot, a Tap Detail's value went into the agent's conversation. The first live test showed what that means in practice: the value appeared in plain text in the agent's chat, and from there it is in the agent's history, its model provider's logs, and the messaging service the chat runs on. The approval message warned about this, but a warning isn't protection, and the point of the project is that agents never hold these values.

## Decision
`get_detail` returns **Open** Details only. For a **Tap** Detail or a card it refuses, logs `refused` (`placeholder only`), asks nobody, and tells the agent to write the Placeholder where the value is needed. A Tap Detail now leaves Quartermaster only through `/fill`, into a message, after the owner taps Approve on the bot. The `purpose` argument is removed, since nothing is approved through `get_detail` any more.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** Tap is placeholder-only | The value never enters an agent's context; one rule, enforced in code | Places without placeholder filling (a calendar event, a web form) can't use Tap Details until a filler exists for them |
| Keep `get_detail` for Tap, tell the agent not to repeat values | Flexible | Relies on the model obeying; history and provider hold the value anyway |
| A third Level ("reveal") for Details the owner accepts being seen | Keeps the escape hatch | More to explain and test; if a value is fine to be seen, make it Open |

## Consequences
- **Good:** "agents never hold a Tap Detail" is now true everywhere, not just in email. Approvals only ever say where a value is going, never "may the agent see it".
- **Bad / accepted costs:** asking the agent "what's my passport number?" no longer works for a Tap Detail; read it from the document. Each new destination (calendar, web forms, checkout) needs its own filler.
