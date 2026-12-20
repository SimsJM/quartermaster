# ADR-011: The log is hash-chained, and its latest hash is sent to an outside witness

- **Status:** accepted
- **Date:** 2026-12-20

## Context
The log is the owner's record of what agents did with their Details: every list, approval, fill and lock. It was a plain file, so anyone with root on the Quartermaster host could delete or change the lines that matter, unnoticed. The critique of 2026-12-17 listed it (mcp-warden and strongroom chain their logs). A hash chain alone doesn't solve it: whoever edits the file can recompute every hash after the edit, and root on the host is the very party a tamper-evident log is for.

## Decision
- **Chain.** Every line carries `prev`, the SHA-256 of the line before it (the first line's is 64 zeros). Lines are written by `log()` only, under an exclusive file lock, since the server and the web page both write.
- **Witness.** The latest line's hash (the head) is sent to a Gotify application with an **app token**, which can post messages but not delete them: at once after `approval`, `filled`, `lock` and `unlock`, otherwise hourly if it changed. A failure is retried the next hour and is not logged (that would move the head).
- **Check, elsewhere.** `quartermaster verify-log` checks the chain and that each witnessed head given on stdin is a line's hash. A head commits to every line before it, so the newest witnessed head alone covers the whole log up to that point. The check runs on another machine against a copy of the log, never on the host it's checking.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** chain + Gotify app as the witness | Gotify is self-hosted and common; app tokens can't delete; small code | One more service to point at; the newest unwitnessed lines can still be removed |
| Chain only | No setup | Root recomputes it: looks like security, isn't |
| Send every line to the witness | No unwitnessed window | Noisy; the witness holds the full log, metadata and all |
| Telegram as the witness | Already set up | A bot can delete its own messages for 48 hours |
| A transparency log (Sigstore Rekor) | Public, strong | Publishes hashes on the internet; a dependency for one person's log |

## Consequences
- **Good:** removing or editing any line up to the newest witnessed head is detected, even by someone with root who recomputes the chain.
- **Bad / accepted costs:** lines after the newest witnessed head (at most an hour; seconds for approvals and fills) can be removed unnoticed. Without a witness configured, only careless edits are caught. Lines written before this change have no links; the chain starts after them. Whoever holds the Gotify **client** token can delete witnessed heads, so it never lives on the Quartermaster host.
