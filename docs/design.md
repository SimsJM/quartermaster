---
name: Quartermaster web page
direction: "F. Console, dark green"
chosen: 2026-12-16
source: quartermaster.py (STYLE, ICONS, page, login_page, details_page)
colors:
  light: {bg: "#fbfbfa", card: "#fff", raised: "#fff", field: "#fff", ink: "#18181b", mute: "#6b6b70", line: "#ececea", line2: "#e2e2df", fill: "#f2f2f0", fill2: "#d9d9d6", accent: "#17603d", on-accent: "#fff", accent-soft: "#e6f2eb", accent-text: "#145535", danger: "#dc2626", ok: "#18663a", ok-bg: "#ebf7ee", bad: "#b42318", bad-bg: "#fdecea"}
  dark: {bg: "#09090b", card: "#111113", raised: "#2c2c32", field: "#0c0c0e", ink: "#ededef", mute: "#8b8b93", line: "#1f1f23", line2: "#2a2a30", fill: "#18181c", fill2: "#33333a", accent: "#2b7a52", on-accent: "#fff", accent-soft: "#13251b", accent-text: "#86d3a8", danger: "#e5484d", ok: "#6fd394", ok-bg: "#0f2417", bad: "#ff8e8e", bad-bg: "#2a1012"}
typography: {family: "-apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif", mono: "ui-monospace, 'SF Mono', Menlo, monospace", base: 15px, h1: 1.75rem/640/-0.03em, h2: 1.15em, label: .92em/550, hint: .85em}
radius: {card: 12px, control: 8px, pill: 99px}
layout: {column: 38rem, solo-column: 23rem, tap-target: 44px}
---

# Quartermaster: design

The look of the web page where the owner adds, replaces, re-levels and deletes the Details their agents may ask for. The code is the source of truth (`STYLE` and `ICONS` in `quartermaster.py`).

**Screens:** `design/screens/` holds every screen rendered from the live code, light and dark: a `.png` to look at and the `.html` the page actually sends (open it in a browser). Mac width for the details page, phone width for all.
**All at once:** `mockups/finished.html` shows every screen on one sheet, light and dark.
**Critique:** 2026-12-16 scored 28/40 (`.impeccable/critique/`); its fixes (intro and key cut, Change password moved, delete checkbox, not-allowed pages, rows reopen, name refill, placeholder contrast) are in.
**How we got here:** `mockups/` holds the three directions shown on 2026-12-16 (D Settings, E Studio, F Console); `mockups/build.py` regenerates them. An earlier round (A Data page, B Sealed, C Pocket) was rejected as dated and deleted.

## Direction

Linear and Vercel's precision, with a dark green accent. Compact 15px system type, hairline borders, one column, lots of space. Dark mode has a faint green glow behind the top bar. It follows the device's light or dark setting. Calm and exact, like a good password manager, not a dashboard.

## Rules

- **Hard limits (security):** no JavaScript, no external files (fonts, icons, images), all CSS in the one `STYLE` string, icons only as inline SVG (`ICONS`), never a value in the HTML. Form actions and field names never change. Every interaction below is plain HTML: radios, checkboxes and `<details>`, styled with CSS (`:has`, `appearance:none`).
- **Sensitive boxes** are text boxes hidden by CSS (`-webkit-text-security`), not password boxes: only those can be shown without JavaScript. Each has its own **Show** tick box, off at first. Spellcheck is off, because some browsers send that text away. A card's expiry takes four digits and CSS draws the slash.
- **Rules under the boxes:** each box has a browser `pattern` and a line that says it. The line is grey while you type and red once you leave the box wrong (`:invalid`, `:user-invalid`). It keeps its space, so the form doesn't jump. The server's checks still decide; `test_unit.py` compares the two.
- **Autofill is off** (`autocomplete=off`), except in the address boxes, where the browser may fill in and remember what's typed.
- **Colour does jobs only.** Green = the primary action, focus, the chosen level's meaning and anything marked **tap**. Red = delete once armed, and errors. Everything else is neutral.
- **Words:** short, plain, warm, no ceremony. The page names no agent ("your agents", "an agent"). Write-only is said once, at the top.
- **The word "plate" must not appear in the sign-in page's HTML**, CSS included: `test_ui.py` checks for it (this is why the segmented control uses `grid-auto-flow` rather than `grid-template-…`).

## Components

| Piece | What it is |
|---|---|
| Logo | The Q-tick: a heavy Q whose tail is a tick, one colour in `currentColor` (`ICONS['brand']`). Files: `logo-mark.svg`, `logo.svg`. Also the tab icon (`FAVICON`, a data URL; the CSP allows `img-src data:` for it). |
| Top bar | Sticky, frosted (`backdrop-filter`). Q-tick mark + name on the left, Change password and Sign out on the right. Only on the details page. |
| Solo card | Sign in, new password, password set, signed out, not allowed. `page()` wraps any body that doesn't start with `<header` in `<main class=solo>` with the lock mark above. Heading says what happened, one quiet line under it, then the form in a card or one green link. |
| New password | The code (mono, spaced), new password with "12 characters or more." under it, "Type it again", Set password, then a quiet "Back". |
| Not allowed | The two forbidden pages: heading "Not allowed", one line on why and what to do, and "Open Quartermaster" when the address is fine. |
| Details page | No intro text: heading, then the list, then Add: a row of buttons for the Kind, then its form. |
| Detail row | One `<details name=rows>` per detail (one open at a time) in a single bordered list. Closed: lock icon (open padlock = open, closed = tap), readable name ("Driving licence"), the slug in mono when it has a dash, level pill, chevron. Open: one box per field, or New value for free text, always empty ("Leave blank to keep it"); an optional field has a **Remove** tick box where a sensitive one has Show. Then the level switch (a card says "Always Tap." instead), Save, and the delete line. After a save or an error, that row comes back open, with a field's error right above its box and the cursor in it. |
| Level switch | A segmented control of two radios named `level`; the chosen segment lifts. The line under it shows the chosen level's meaning (CSS `:has`): this is the only place the meanings are spelled out. Rows use the `form=` attribute. |
| Delete | A small red-accent "I'm sure" checkbox (the `confirm` field, `required`). Delete is muted text until it is ticked, then a red button. |
| Messages | Tinted bar with a dot at the top: green `.msg` (`role=status`), red `.err` (`role=alert`). Wording comes from the handlers; errors start with a capital. After an Add error the name is refilled (never the value). |
| After a save | The save answers 303 to `/` (Post/Redirect/Get); the message and the row to reopen ride in a one-read, HttpOnly, SameSite=Strict cookie (`av_note`, 60 s), so a reload never sends the form again and no message text sits in the URL. |
| Session ended | A form sent after the session ended goes to `/?expired=1`: the sign-in page says "Your session ended, so nothing was saved. Sign in and try again." |
| Not found / error | Unknown addresses and a form address opened as a link get a styled "Not found" (404/405); a crash gets "Something went wrong" (500). Both carry the page's normal security headers and a link back. |
| Long names | Up to 40 characters: the row's name and slug cut off with "…" so the pill and chevron keep their place; messages wrap anywhere. Inputs are 16px so iOS Safari doesn't zoom when one is focused. |
| Empty state | "Nothing here yet. Add the first detail below." in a card. |

## Accessibility

Labels on every field, legends on the level groups, `aria-hidden` icons, visible green focus ring on every control (segments and switches included), 44px controls, AA contrast in both schemes.
