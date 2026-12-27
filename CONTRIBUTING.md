# Contributing to Quartermaster

Thanks for helping. Bug reports, fixes and docs are all welcome. For a big change, open an issue first so we can agree on it before you build it.

## Set up

You need Python 3.12+ and `openssl`.

```bash
git clone https://github.com/SimsJM/quartermaster.git && cd quartermaster
python3 -m venv .venv && .venv/bin/pip install -r requirements.lock
```

## Test

Run all three before you open a pull request. They must all pass:

```bash
.venv/bin/python -I tests/test_unit.py quartermaster.py
.venv/bin/python -I tests/test_e2e.py quartermaster.py
.venv/bin/python -I tests/test_ui.py quartermaster.py
# the till needs Playwright and Camoufox (camoucat), and skips without them
.venv/bin/python -I tests/test_till.py till.py
```

The unit tests cover the logic. The two round-trip tests run the real server over HTTPS with a throwaway config and Telegram faked. Every new rule gets a check in one of them, next to the checks for the rule it sits beside.

## Rules

- **One file.** Quartermaster stays a single `quartermaster.py` that a person can read in an afternoon. Don't split it into a package.
- **Never log, show or return a value** where the rules don't allow it. `log()` refuses a `value` field; keep it that way, and keep values out of error messages and HTML.
- **No JavaScript and no external files on the web page.** Everything is plain HTML forms, inline CSS and inline SVG, under a strict Content Security Policy.
- **Approval comes only from Quartermaster's own bot.** Nothing an agent or its host sends may count as approval ([ADR-008](docs/adr/ADR-008-approval-on-quartermasters-own-bot.md)).
- **Cards never reach an agent.**
- **Use the glossary's words.** Names, UI text and messages use the terms in [`GLOSSARY.md`](GLOSSARY.md).
- **No new dependencies** without agreeing it in an issue first. Pin any change in `requirements.lock`.
- **A design decision gets an ADR** in [`docs/adr/`](docs/adr/), from the template there. Supersede an accepted ADR; don't rewrite it.

## AI-assisted contributions

Quartermaster is built with AI coding agents, so AI-assisted pull requests are welcome. Say so in the pull request description. You're responsible for having run the tests and for understanding the change. Keep the `Co-Authored-By` trailers in your commits.

## Pull requests

Keep each pull request to one change, and say what it does and why. If you change what users see, add a line under "Unreleased" in [`CHANGELOG.md`](CHANGELOG.md).

`AGENTS.md` and `CLAUDE.md` are notes for coding agents. You can ignore them.

To report a security problem, don't open an issue. See [SECURITY.md](SECURITY.md).
