# ADR-004: The product is called Quartermaster

- **Status:** accepted
- **Date:** 2026-12-16

## Context
"Agentic Vault" was a working name. It is close to an existing project, Agent Vault, and "vault" and "secrets" describe the crowded developer-API-key space, not this product: a person's own details, released to an agent only when the person approves.

## Decision
Call it **Quartermaster**: it keeps the stores, hands out exactly what is needed on request, and logs it.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** Quartermaster | Says what it does; no clash among agent-secrets tools | A common word, and a PyPI name is taken: the package isn't published there |
| Keep Agentic Vault | No work | Near-clash with Agent Vault; generic |
| Purser | Valuables and money | Taken twice by agent tools |
| Chamberlain | Keeper of household affairs | A well-known brand |
