# Agent notes

## Naming

The product is called **Quartermaster**. Use the terms in `GLOSSARY.md` and avoid the words it lists under _Avoid_.

## Rules that must hold

- `quartermaster.py` stays one file; `till.py` is the separate checkout process (ADR-013), kept apart because it reads hostile pages. Tests: `python -I tests/test_unit.py quartermaster.py`, `python -I tests/test_e2e.py quartermaster.py`, `python -I tests/test_ui.py quartermaster.py`. All three must pass.
- A value is never logged, put in HTML, returned by `list_details` or `ls`, or put in an error message.
- Only a tap on Quartermaster's own Telegram bot, from `notify.chat_id`, on a request id made by `approve()`, releases a Tap Detail. Never add another way. An answer given to Scout through `/ask` (ADR-012) releases nothing here, and that path must never read a Detail.
- A card value leaves Quartermaster only to `till.py`, over its pipe, after the owner taps Pay on a checkout. Never into text, a log, an error, or the browsing server's request or answer. The till never prints it.
- While `locked()` is true, every MCP tool refuses (in `caller()`; the connection stays up), `/fill`, `/redact` and `/ask` get 423 in `guard()`, and `approve()` asks nothing. Only the owner (bot) or root (CLI) locks or unlocks.
- Every log line goes through `log()`, which chains it under a file lock. Never write the log any other way; `verify-log` must keep passing.
- `get_detail` returns Open Details only: never a Tap Detail or a card (ADR-010). Cards are never filled by `/fill` and never matched by `/redact`.
- The web page has no JavaScript and no external files; icons are inline SVG.
- Design decisions go in `docs/adr/` (next free number, from `_template.md`); user-visible changes go under "Unreleased" in `CHANGELOG.md`.

## Design

The web page's look is described in `docs/design.md`: a 15 px system font, hairline borders, one column, a dark green accent (`#17603d`, `#2b7a52` in dark mode), colour only for the primary action, focus and Tap. The logo is the Q-tick in `docs/img/`.
