# ADR-005: The web page relies on the network's front door and a password, not device certificates

- **Status:** accepted
- **Date:** 2026-12-16
- **Supersedes:** the device-certificate part of [ADR-003](ADR-003-web-page-device-certificate-and-telegram-code.md)

## Context
Device certificates worked on the server side, but getting a desktop browser to offer one failed repeatedly (keychain import, duplicate identities, trust). Others who self-host this will each have their own front door (Tailscale, a reverse proxy with single sign-on, Cloudflare Access), and a built-in lock would fight it.

## Decision
Quartermaster does its own sign-in (password, lockout, reset code by the bot, same-site check, values never shown) and an address allow-list (`ui_allow_from`). **Who can reach the page is the front door's job.** Device certificates are removed. The page keeps its own certificate, which devices trust once.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** front door + password | Works today; fits any self-hoster's setup; about 80 fewer lines | Until a VPN is in front, anything on the allowed subnet can reach the sign-in page (still needs the password; 5 tries, then locked) |
| Keep device certificates | Strongest lock | Brittle in browsers |
| Passkeys | Friendly, device-bound | Need a hostname, a trusted certificate and a script on the page |

## Consequences
- Next: a VPN such as Tailscale as the front door, then consider passkeys.
