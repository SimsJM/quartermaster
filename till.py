#!/usr/bin/env python3
"""Quartermaster's till (ADR-013): the one process that touches a payment page. Quartermaster starts it per checkout.

It reads pages written by strangers, so it is not Quartermaster's server process, and it gets the card only after the
owner's tap. It speaks JSON lines on stdin and stdout, and never writes a card value anywhere.

  in:  {"ws": ..., "engine": "firefox", "state": <Playwright storage_state>, "url": ..., "providers": [host, ...]}
  out: {"reading": {"origin", "provider", "total", "currency"}}  or  {"stop": why}
  in:  {"card": {"number", "expiry", "cvv", "postcode"}}  or  {"cancel": true}
  out: {"done": "clicked", "after": origin}  or  {"stop": why}  or  {"handover": why}

Needs Playwright (`pip install playwright`); the browser itself runs elsewhere (Scout's disposable browser VM).
"""
import json, re, sys, urllib.parse

PAY = re.compile(r"^\s*(pay\b(?!pal| later| in )|place (my )?order|buy now|complete (my )?(order|purchase|payment)|confirm (and pay|order|payment))", re.I)
NOT_PAY = re.compile(r"paypal|apple pay|google pay|klarna|clearpay|express|link|pay later|pay in \d", re.I)
RECURRING = re.compile(r"per month|/\s?month|monthly|subscription|subscribe|free trial|recurring|per year|/\s?year|annually|auto-?renew", re.I)
AMOUNT = re.compile(r"([£$€])\s?(\d{1,3}(?:,\d{3})*(?:\.\d{2})|\d+\.\d{2})")
CURRENCY = {"£": "GBP", "$": "USD", "€": "EUR"}
SAVE = re.compile(r"save (my |this )?(card|payment|details|info)|remember (my |this )?card|securely save|click to pay|\blink\b.*(faster|checkout)", re.I)
FIELDS = {   # how card inputs name themselves inside a provider's frame
    "number": 'input[autocomplete="cc-number"], input[name="cardnumber"], input[name="number"], input[name="encryptedCardNumber"]',
    "expiry": 'input[autocomplete="cc-exp"], input[name="exp-date"], input[name="expiry"], input[name="encryptedExpiryDate"]',
    "cvv": 'input[autocomplete="cc-csc"], input[name="cvc"], input[name="cvv"], input[name="encryptedSecurityCode"]',
}
POSTCODE = 'input[autocomplete="postal-code"], input[name="postal"], input[name="postalCode"]'
THREE_DS = re.compile(r"3d.?secure|3ds|three-?d-?s|/acs\b|\bacs\.", re.I)   # a bank's challenge frame (hCaptcha's "challenge" isn't one)
DONE = re.compile(r"thank you|order (is )?confirmed|order number|payment (was )?successful|we.ve received your order", re.I)


class Stop(Exception):
    pass


def say(**msg):
    print(json.dumps(msg), flush=True)


def host(url):
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def provider_of(h, providers):
    return next((p for p in providers if h == p or h.endswith("." + p)), None)


def read(page, providers):
    """What the owner is asked about, read from the page itself. Stops rather than guess."""
    if urllib.parse.urlsplit(page.url).scheme != "https" and host(page.url) not in ("localhost", "127.0.0.1"):
        raise Stop("the payment page isn't https")
    if provider_of(host(page.url), providers):
        raise Stop("the whole page is the payment provider's (a hosted payment page): not handled yet, hand over")
    frames = [f for f in page.frames if f != page.main_frame and f.locator(FIELDS["number"]).count()]
    if not frames:
        raise Stop("no card field on this page")
    hosts = {host(f.url) for f in frames}
    names = {provider_of(h, providers) for h in hosts}
    if None in names or len(names) != 1:
        raise Stop(f"card fields from {', '.join(sorted(hosts))}, not a listed payment provider")
    if page.main_frame.locator("input[autocomplete^='cc-'], input[name*='card' i]").count():
        raise Stop("card fields on the shop's own page, where every script on it can read them")
    text = page.locator("body").inner_text()
    if RECURRING.search(text):
        raise Stop("the page mentions a subscription, trial or repeat payment")
    totals = {m for line in text.splitlines() if re.search(r"\btotal\b", line, re.I) and not re.search(r"sub-?total", line, re.I)
              for m in AMOUNT.findall(line)}
    if len(totals) != 1:
        raise Stop("can't read one total on the page" if not totals else "the page shows more than one total")
    (symbol, amount), = totals
    buttons = [b for b in page.get_by_role("button").all()   # includes <input type=submit>
               if b.is_visible() and PAY.search(label(b)) and not NOT_PAY.search(label(b))]
    if len(buttons) != 1:
        raise Stop("no pay button" if not buttons else "more than one pay button")
    return {"origin": host(page.url), "provider": names.pop(), "total": amount, "currency": CURRENCY[symbol]}, frames, buttons[0]


def label(el):
    return (el.inner_text() if el.evaluate("e => e.tagName") != "INPUT" else el.get_attribute("value") or "").strip()


def untick_saves(page, frames):
    for frame in [page.main_frame, *frames]:
        for box in frame.get_by_role("checkbox").all():
            name = box.evaluate("e => (e.labels && [...e.labels].map(l => l.innerText).join(' ')) || e.getAttribute('aria-label') || ''")
            if SAVE.search(name or "") and box.is_checked():
                box.uncheck()
                if box.is_checked():
                    raise Stop("couldn't untick a box that would save the card at the shop")


def fill(frames, card):
    for key, selector in FIELDS.items():
        found = [f.locator(selector) for f in frames if f.locator(selector).count()]
        if len(found) != 1 or found[0].count() != 1:
            raise Stop(f"can't find exactly one {key} field")
        value = card[key]
        if key == "expiry":   # MM/YY or M/YYYY, typed as MMYY
            month, year = value.split("/")
            value = f"{int(month):02d}{year[-2:]}"
        found[0].press_sequentially(value.replace(" ", ""), delay=40)
    for f in frames:
        if f.locator(POSTCODE).count() == 1 and card.get("postcode"):
            f.locator(POSTCODE).press_sequentially(card["postcode"], delay=40)


def main():
    from playwright.sync_api import sync_playwright
    start = json.loads(sys.stdin.readline())
    providers = [p.lower() for p in start["providers"]]
    with sync_playwright() as pw:
        browser = getattr(pw, start.get("engine", "firefox")).connect(start["ws"])
        ctx = browser.new_context(storage_state=start["state"])   # our own context: no other client can see it
        try:
            page = ctx.new_page()
            page.goto(start["url"], wait_until="load")
            page.wait_for_timeout(1500)   # card frames load after the page
            try:
                reading, _, _ = read(page, providers)
            except Stop as e:
                return say(stop=str(e))
            say(reading=reading)
            answer = json.loads(sys.stdin.readline() or "{}")
            card = answer.get("card")
            if not card:
                return say(stop="not approved")
            try:
                again, frames, button = read(page, providers)
                if again != reading:
                    raise Stop("the page changed after the approval")
                untick_saves(page, frames)
                fill(frames, card)
                del card, answer
                if read(page, providers)[0] != reading:
                    raise Stop("the page changed while the card was typed")
            except Stop as e:
                return say(stop=str(e))
            before = {f.url for f in page.frames}
            button.click()   # once: never again, whatever happens next
            for _ in range(30):
                page.wait_for_timeout(500)
                if any(THREE_DS.search(f.url) for f in page.frames if f.url not in before):
                    return say(handover="the bank wants 3-D Secure in the browser")
                if DONE.search(page.locator("body").inner_text()):
                    break
            say(done="clicked", after=host(page.url))
        finally:
            ctx.close()


if __name__ == "__main__":
    main()
