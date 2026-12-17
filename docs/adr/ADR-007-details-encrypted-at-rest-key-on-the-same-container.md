# ADR-007: details.json is encrypted at rest; the key is a separate file on the same host, for now

- **Status:** accepted
- **Date:** 2026-12-16

## Context
`details.json` held every value as plain JSON (root only, mode 600). A plain file is one careless copy (a support bundle, a file sync, a snapshot export) away from leaking everything. There is no hardware key store in an LXC container, and a key typed at each start would stop the service coming back after a reboot.

## Decision
`details.json` is sealed with AES-GCM (`cryptography`, already a dependency) under a random 32-byte key in `/etc/quartermaster/details.key` (root, 600), created on first write. `load` and `save` do it, so every reader and writer is covered. A plain file from before still reads, and `quartermaster encrypt` (run by setup) seals it.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** key in its own file on the same host | No new library; restarts unattended; a copied `details.json` alone is useless; tampering is detected | Root on the host (or the hypervisor) can read both files |
| Key typed at each start | Disk alone reveals nothing | The service stays down after every reboot |
| Key held elsewhere, fetched at start | Root on this host alone isn't enough | A second service to run and secure |
| No encryption | Simplest | Fails the first question any reviewer asks |

## Consequences
- **Bad / accepted costs:** no protection against root on the host. Lose `details.key` and the Details are gone; there are no backups, on purpose.
- **Follow-ups:** a key held off the host.
