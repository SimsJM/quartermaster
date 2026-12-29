# Checkout hand-over, version 1

How a browsing server (Scout) hands a guest checkout to Quartermaster at the payment page, so the card is typed and paid by Quartermaster and never by the browsing server or its agent ([ADR-013](adr/ADR-013-checkout-a-till-scout-is-cut-off-from.md)).

## The request

`POST https://<quartermaster>:8443/checkout` with the **checkout token** (`quartermaster token scout checkout`) as a bearer token. It can't reach the tools, `/fill`, `/redact` or `/ask`.

```json
{
  "version": 1,
  "task": "basket-7f3a",
  "agent": "ada",
  "ws": "wss://<browser host>:<port>/<path>",
  "engine": "firefox",
  "url": "https://shop.example/checkout/payment",
  "state": {"cookies": [...], "origins": [...]},
  "card": "shopping-card"
}
```

- `task`: letters, digits, `.`, `-` and `_`. One checkout per task, ever, also across restarts (kept in `/etc/quartermaster/checkouts`). A second request for the same task is refused.
- `ws`: the Playwright browser server for this task's disposable browser. Its `host:port` must be listed in `checkout.browsers`.
- `engine`: only `firefox`, the default. The browser must be Camoufox: it keeps the till's script out of the page's sight. In Chrome, a hostile page read the card number from it.
- `state`: the task context's `storage_state()` (cookies and storage), so the till's own context carries the basket.
- `card`: the name of a card Detail.

Quartermaster believes none of the page's details from this request. Its till reads the shop, the payment provider, the total and the currency itself.

## What happens

1. The till opens **its own context** in that browser with `state`, and loads `url`. A Playwright client sees only its own contexts, so the browsing server can't see the till's tab.
2. It stops without asking anyone (outcome `not paid`, as it never had the card) if the page isn't https, is a provider's hosted page, has card fields outside a listed provider's frame or on the shop's own page, mentions a subscription or trial (there or in the provider's frame), shows no single total, has no single pay button, or shows another amount on it. If the button shows no price, it also stops when the page shows a price above the total. The button can be on the shop's page or in the provider's frame with the card fields.
3. Otherwise the owner gets one message on Quartermaster's bot: the shop, the provider, the total and currency as shown, and the card's name and last 4, with Pay and Deny buttons. No answer in 2 minutes means no. While Quartermaster is locked, the request gets 423.
4. After Pay, the till re-reads the page and stops if anything changed. It unticks any box that would save the card at the shop, sets the card's values on the provider's own fields, checking the frame's host at that moment, out of reach of the page's own scripts (never by typing: keys go wherever the focus is, and a shop script can move it), checks they landed there, re-reads again, unticks again, and clicks the pay button **once**.
5. **Cut the browsing server off now.** As soon as it sends the request, it should close its own connection to the browser (and the browser's own host should drop it: Scout's browser process does), and not touch the browser again until it gets the answer.

## The answer

HTTP 200 with:

```json
{"version": 1, "task": "basket-7f3a", "outcome": "paid"}
```

`outcome` is one of:

- `paid`: Pay was clicked once and the page then showed an order confirmation.
- `not paid` (with `why`, for example `not approved`): the till stopped before it typed the card. Nothing was paid.
- `handover` (with `why`): the owner finishes or checks by hand. Once the till starts to type the card, everything but a confirmation is `handover`: a page that changed, a click with no confirmation, a 3-D Secure check that wasn't finished within 45 seconds, a till that went quiet. The shop's own script can send the card before the click. **Never retry a `handover`.** It may have paid.

After a tap on Pay, the bot also tells the owner how it ended. The shop's confirmation email is the proof.

Errors: 403 for a wrong address or token, 413 for a request over 5 MB, 423 while locked, 400 with `{"error": …}` for a bad request. All of them mean that nothing was paid. An answer comes within 7 minutes.

## Settings (`checkout` in `config.json`)

| Key | Meaning |
|---|---|
| `enabled` | `false` by default. Checkout does nothing until it is `true`. |
| `browsers` | `host:port` of each browser that `ws` may point at. |
| `providers` | Hosts whose frames may receive a card (a host or its subdomains). Default: Stripe, Adyen, Braintree, Checkout.com, Worldpay, Opayo, Sage Pay and Barclaycard. |
| `python`, `till` | The Python with Playwright installed that runs the till, and the path to `till.py`. Defaults: Quartermaster's own Python and the `till.py` next to it. |
| `user` | Run the till as this user (recommended: one that can't read `/etc/quartermaster`). Default: Quartermaster's own. |
| `ca` | The browser's certificate file, if it's self-signed, for `wss://`. The till's user must be able to read it. |
| `allow_http` | Tests only: lets `url` be `http://`. |

## Set it up

1. Set up the browser. For Scout, follow its [checkout guide](https://github.com/SimsJM/scout/blob/main/docs/checkout-spec.md), and copy the browser's certificate to `/root/browser.pem` here.
2. Copy `till.py` and `deploy/checkout.sh` to `/root`, then run `sh checkout.sh <browser host:port> /root/browser.pem` as root. It makes a user for the till that can't read your Details, gives it a virtualenv of its own with Playwright, and fills in the settings above. **Checkout stays off.** The till's Playwright must match the browser's, to the minor version.
3. Make Scout's token with `quartermaster token scout checkout`, and store a card on the web page.
4. Set `checkout.enabled` to `true` in `config.json`. Set it back to stop all checkouts.

The till gets a bare environment and no stderr, so nothing it does can reach Quartermaster's journal, and an error reaches Quartermaster as its type only.

## Not handled yet

Hosted payment pages (the whole page on the provider), 3-D Secure inside the browser (handed over), and pages in languages other than English. `$` is shown as "dollars (check which)".

The till doesn't fill addresses. The browsing server does that on the way, with placeholders that `/fill` fills.
