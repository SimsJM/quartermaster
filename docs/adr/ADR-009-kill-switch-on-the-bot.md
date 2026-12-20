# ADR-009: A kill switch on the bot: /lock refuses every agent request until /unlock

- **Status:** accepted
- **Date:** 2026-12-20

## Context
If the agent's host is compromised, or the owner sees an approval request they didn't expect, they need to stop everything at once, from their phone, without a terminal. Until now the only levers were root on the Quartermaster host (rotate tokens, stop the service). The critique of 2026-12-17 listed a kill switch as a gap; mcp-warden has one on Telegram.

## Decision
The owner sends **/lock** to Quartermaster's own bot. Until they send **/unlock**, every agent request (MCP tools, `/fill`, `/redact`) is refused with HTTP 423, any approval waiting for a tap is denied, and nothing new is asked. **/status** says which. Root can do the same with `quartermaster lock` and `quartermaster unlock`.

- Only the owner's account (`notify.chat_id`), in their own chat with the bot, counts. Anyone else gets no reply, and the attempt is logged.
- The lock is a file, `/etc/quartermaster/locked`, so it survives a restart. It is checked on every request, after the address and token checks.
- The bot's `/` menu lists the three commands, so locking is one tap.
- The web page still works while locked, so the owner can fix things.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** /lock on the bot, stored as a file | One tap from the phone; survives restarts; works with no new port | Trusts Telegram's account identity, as approvals already do |
| Lock held in memory | No file | A restart, or a crash an attacker causes, would unlock it |
| Lock per agent | Finer | One agent today; per-agent scoping is its own roadmap item |
| Only the command line | No bot change | Needs a terminal and root, which is too slow in an incident |

## Consequences
- **Good:** one tap stops every agent, including anything holding a stolen token, and nothing is released while the owner works out what happened.
- **Bad / accepted costs:** a sending tool that redacts what the agent reads (as ADR-006 requires) fails closed while locked, so the agent also can't read mail then. Whoever holds the owner's Telegram account can unlock, just as they could already approve.

## Amendment, 2026-12-20
The first version refused the MCP connection itself with HTTP 423. An agent framework that (re)started while Quartermaster was locked treated that as a broken server and stopped trying, so after `/unlock` the agent still had no Quartermaster tools until it was restarted. Now the connection stays up while locked and **every tool call** is refused with the same message; `/fill` and `/redact` still get 423. Nothing more is shared either way.

