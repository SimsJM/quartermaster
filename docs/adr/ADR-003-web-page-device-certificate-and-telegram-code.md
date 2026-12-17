# ADR-003: The web page opens only on enrolled devices, plus a password; reset by a code from the bot

- **Status:** accepted; the device-certificate part is superseded by [ADR-005](ADR-005-front-door-not-device-certificates.md). The reset code stands.
- **Date:** 2026-12-16

## Context
The owner wants to add Details from a phone as well as a computer, and to reset the page password without a terminal. A password alone lets anyone who reaches the page try it.

## Decision
Every browser presents a **device certificate** (mutual TLS) before anything is shown, then a **password**. A forgotten password is reset with a **6-digit code** sent by the bot (10 minutes, 5 tries, one code per 10 minutes); the command line stays the fallback.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** device certificate + password, code by Telegram | No scripts on the page; standard | One install per device |
| Passkey | Nicest to use | Needs JavaScript; needs a hostname and trusted certificate |
| Allow the phone's IP or MAC | Trivial | Randomised and spoofable |
| A reset link by Telegram | One tap | Link previews can use it up |
| Reset by email | No bot needed | The agent reads the inbox |
| Reset through the agent | Same app | Hands a key to the party the vault distrusts |

## Consequences
- Password reset needs the bot working.
