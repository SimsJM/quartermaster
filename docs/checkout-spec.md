# Checkout hand-over, version 1

How a browsing server (Scout) hands a guest checkout to Quartermaster at the payment page, so the card is typed and paid by Quartermaster and never by the browsing server or its agent ([ADR-013](adr/ADR-013-checkout-a-till-scout-is-cut-off-from.md)).

## The request

`POST https://<quartermaster>:8443/checkout` with the **checkout token** (`quartermaster token scout checkout`) as a bearer token. It can't reach the tools, `/fill`, `/redact` or `/ask`.

```json
{
  "version": 1,
  "task": "basket-7f3a",
  "agent": "ada",
  "ws": "ws://<browser host>:<port>/<path>",
  "engine": "firefox",
  "url": "https://shop.example/checkout/payment",
  "state": {"cookies": [...], "origins": [...]},
  "card": "shopping-card"
}
```

- `task`: letters, digits, `.`, `-` and `_`. One checkout per task, ever, also across restarts (kept in `/etc/quartermaster/checkouts`). A second request for the same task is refused.
- `ws`: the Playwright browser server for this task's disposable browser. Its `host:port` must be listed in `checkout.browsers`. It must be started with `main_world_eval=True` (Camoufox): the till sets card values inside the provider's frame, without the keyboard.
- `engine`: `firefox` (default), `chromium` or `webkit`.
- `state`: the task context's `storage_state()` (cookies and storage), so the till's own context carries the basket.
- `card`: the name of a card Detail.

Quartermaster believes none of the page's details from this request. Its till reads the shop, the payment provider, the total and the currency itself.

## What happens

1. The till opens **its own context** in that browser with `state`, and loads `url`. A Playwright client sees only its own contexts, so the browsing server can't see the till's tab.
2. It stops (outcome `handover`) without asking anyone if the page isn't https, is a provider's hosted page, has card fields outside a listed provider's frame or on the shop's own page, mentions a subscription or trial, shows no single total, or has no single pay button.
3. Otherwise the owner gets one message on Quartermaster's bot: the shop, the provider, the total and currency as shown, and the card's name and last 4, with Pay and Deny buttons. No answer in 2 minutes means no. While Quartermaster is locked, the request gets 423.
4. After Pay, the till re-reads the page and stops if anything changed. It unticks any box that would save the card at the shop, sets the card's values on the provider's own fields (never by typing: keys go wherever the focus is, and a shop script can move it), checks they landed there, re-reads again, unticks again, and clicks the pay button **once**.
5. **Cut the browsing server off now.** As soon as it sends the request, it should close its own connection to the browser (and the browser VM's firewall should drop it), and not touch the browser again until it gets the answer.

## The answer

HTTP 200 with:

```json
{"version": 1, "task": "basket-7f3a", "outcome": "paid"}
```

`outcome` is one of:

- `paid`: Pay was clicked once and the page then showed an order confirmation.
- `not paid` (with `why`, for example `not approved`): the till stopped before clicking. Nothing was paid.
- `handover` (with `why`): the owner finishes or checks by hand. After the card has been sent, everything except an explicit stop before the click is `handover`: a click with no confirmation, 3-D Secure, a till that went quiet. **Never retry a `handover`.** It may have paid.

The shop's confirmation email is the proof.

Errors: 403 for a wrong address or token, 423 while locked, 400 with `{"error": …}` for a bad request.

## Settings (`checkout` in `config.json`)

| Key | Meaning |
|---|---|
| `enabled` | `false` by default. Checkout does nothing until it is `true`. |
| `browsers` | Hosts that `ws` may point at: the disposable browser VMs. |
| `providers` | Hosts whose frames may receive a card (a host or its subdomains). Default: Stripe, Adyen, Braintree, Checkout.com, Worldpay, Opayo, Sage Pay and Barclaycard. |
| `python`, `till` | The Python with Playwright installed that runs the till, and the path to `till.py`. Defaults: Quartermaster's own Python and the `till.py` next to it. |
| `user` | Run the till as this user (recommended: one that can't read `/etc/quartermaster`). Default: Quartermaster's own. |
| `allow_http` | Tests only: lets `url` be `http://`. |

The till gets a bare environment and no stderr, so nothing it does can reach Quartermaster's journal, and an error reaches Quartermaster as its type only.

## Not handled yet

Hosted payment pages (the whole page on the provider), filling a delivery address, 3-D Secure inside the browser (handed over), pay buttons inside frames, and pages in languages other than English. `$` is shown as "dollars (check which)".
