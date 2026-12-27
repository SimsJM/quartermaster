# ADR-013: Checkout: a till the browsing server is cut off from reads the page, asks once, then types the card and pays

- **Status:** accepted (2026-12-23); first build 2026-12-27, off by default
- **Date:** 2026-12-22
- **Supersedes:** none

## Context
An agent can find something to buy, and a browsing server ([Scout](https://github.com/SimsJM/scout)) can take a guest checkout to the payment page. The card lives only in Quartermaster. Unlike email (ADR-006):

1. **The card must not reach anything the agent's side controls.** A browsing server that types the card can read it back, change the page, or fake what Quartermaster "reads". Typing the card into a browser that the browsing server still controls amounts to giving it the card.
2. **The approval must show what is true,** read by Quartermaster itself, not claimed by the browsing server.
3. **The page belongs to the shop.** It decides the total shown, which frames exist and how buttons are labelled. Banks often skip 3-D Secure ("frictionless" payments), so it can't be relied on as a second check.

A first draft had Quartermaster drive the browsing server's own tab over CDP. A hostile review rejected it: Scout runs Camoufox, a Firefox, not Chromium, and a compromised browsing server controls whatever Quartermaster connects to.

## Decision
**Each shopping task runs in its own disposable browser. At the payment page the browsing server hands over its session and is cut off. Quartermaster's till opens its own context in that browser, reads the page, asks the owner once, then types the card and pays once.**

- `POST /checkout` with its own token ([docs/checkout-spec.md](../checkout-spec.md)). The request names the browser, the URL, the session (`storage_state`) and the card. Nothing it says about the page is believed.
- `till.py` is a separate process, because it reads hostile pages. It gets the card over a pipe only after the owner taps Pay, and never writes it anywhere.
- The approval shows the shop, the provider, the total and currency as read from the page, and the card's name and last 4.
- The card goes only into frames from a fixed list of payment providers (`checkout.providers`), never into fields on the shop's own page, where every script on it can read them.
- The till stops rather than guesses: two pay buttons, a subscription or trial, card fields outside a listed provider, a hosted payment page, a total it can't read, a page that changes after the tap, or 3-D Secure in the browser.
- It unticks any box that would save the card at the shop. It clicks Pay once. One checkout per task. If the outcome is unclear, it hands back to the owner.
- `/lock` stops checkouts too. The log holds the shop, the total, the card's name and the outcome, never the number.

## Options considered
| Option | For | Against |
|---|---|---|
| **Chosen:** a disposable browser per task, the browsing server cut off, a separate till pays | No live controller on the agent's side while the card is in the browser; the shop sees the same browser and fingerprint | One browser VM per task; the most code |
| Quartermaster drives the browsing server's own tab (CDP) | No new machine | Wrong engine (Camoufox is Firefox), and a compromised browsing server sees the card and can fake the page |
| A separate till browser, with cookies moved into it | The card never touches the shopping browser | Anti-bot cookies may be tied to the browser's fingerprint |
| The browsing server fills the card through a fill token | Simplest | Puts the token and the number on the riskiest machine |
| Card networks' agent payments | Built for this | No UK route for an individual yet |

## Consequences
- **Good:** one tap per purchase; the card stays in Quartermaster until the till types it into a provider's frame; the approval shows what was read from the page, not what was claimed.
- **Bad / accepted costs:**
  - A dishonest page can show one total and charge another. On frictionless payments the tap is the only check.
  - A payment the owner approved is authorised, so a wrong one may be harder to dispute.
  - The till adds Playwright on Quartermaster's side.
  - Hosted payment pages and address filling aren't handled yet, and some checkouts will be handed back.
- **Evidence:** a spike on 2026-12-23 showed three things. Camoufox can type into Stripe's cross-origin card frame. A second Playwright client sees none of the first one's contexts. Whoever controls the browser can read the card field back. `tests/test_till.py` runs the till against Camoufox with Stripe in test mode: it pays once, Deny pays nothing, and each stop rule holds.

## Amendments
**2026-12-27, once Scout's side was built:**
- **The disposable browser is a container, not a VM.** Scout's browser runs in a process of its own that lets the till in, cuts Scout off, and ends when the till leaves. Docker starts it again, empty.
- **A stop before the approval is `not paid`.** The till has no card then. `handover` now always means "it may have paid".
- **Scout fills the delivery address**, with placeholders, before the payment page. The till doesn't.
