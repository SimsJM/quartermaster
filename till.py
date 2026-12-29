#!/usr/bin/env python3
"""Quartermaster's till (ADR-013): the one process that touches a payment page. Quartermaster starts it per checkout.

It reads pages written by strangers, so it is not Quartermaster's server process, and it gets the card only after the
owner's tap. It speaks JSON lines on stdin and stdout, and never writes a card value anywhere: errors are reported by
their type only.

  in:  {"ws": ..., "engine": "firefox", "state": <Playwright storage_state>, "url": ..., "providers": [host, ...]}
  out: {"reading": {"origin", "provider", "total", "currency"}}  or  {"stop": why}
  in:  {"card": {"number", "expiry", "cvv", "postcode"}}  or  {"cancel": true}
  out: {"stop": why} (the card was never typed)  or  {"typing": true}, then {"done": "clicked", "confirmed": bool}
       After "typing", anything else, or nothing, means: it may have paid. A shop's script can send the card by itself.

Needs Playwright (`pip install playwright`); the browser itself runs elsewhere (Scout's disposable browser).
"""
import json, re, sys, time, urllib.parse

PAY = re.compile(r"^\s*(pay\b(?!pal| later| in )|place (my )?order|buy now|complete (my )?(order|purchase|payment)|confirm (and pay|order|payment))", re.I)
NOT_PAY = re.compile(r"paypal|apple pay|google pay|klarna|clearpay|(?<!american )express|link|pay later|pay in \d|gift card|pay\b.{0,20}\b(?:with|via|by|using)\b(?!.*\b(?:card|visa|mastercard|amex|american express|stripe)\b)", re.I)
RECURRING = re.compile(r"per (?:week|month|quarter|year|annum)|/\s?(?:mo|month|wk|week|yr|year)\b|monthly|annually|every (?:\w+ )?(?:week|month|quarter|year)s?\b"
                       r"|\brenew(?:s|al|ed)\b|auto-?renew|recurring|free trial|subscription"
                       r"|subscribe(?! (?:to|for)\b[^.£$€\n]{0,40}(?:newsletter|e-?mails?|mailing list))", re.I)
AMOUNT = re.compile(r"([£$€])\s?(\d{1,3}(?:,\d{3})*(?:\.\d{2})|\d+\.\d{2})")
# On the pay button, any price counts, with or without pennies or a symbol.
MONEY = r"£|€|\$|(?:GBP|EUR|USD|pounds)\b"
PRICE = re.compile(rf"({MONEY})?\s?(\d[\d,]*(?:\.\d+)?)\s?({MONEY})?", re.I)
SYMBOL = {"gbp": "£", "pounds": "£", "eur": "€", "usd": "$"}
CURRENCY = {"£": "GBP", "€": "EUR", "$": "dollars (check which)"}
SAVE = re.compile(r"save (my |this )?(card|payment|details|info)|remember (my |this )?card|securely save|click to pay|\blink\b.*(faster|checkout)", re.I)
FIELDS = {   # how card inputs name themselves inside a provider's frame
    "number": 'input[autocomplete="cc-number"], input[name="cardnumber"], input[name="number"], input[name="encryptedCardNumber"]',
    "expiry": 'input[autocomplete="cc-exp"], input[name="exp-date"], input[name="expiry"], input[name="encryptedExpiryDate"]',
    "cvv": 'input[autocomplete="cc-csc"], input[name="cvc"], input[name="cvv"], input[name="encryptedSecurityCode"]',
}
POSTCODE = 'input[autocomplete="postal-code"], input[name="postal"], input[name="postalCode"]'
ANY_CARD = ", ".join(FIELDS.values())
THREE_DS = re.compile(r"3d.?secure|3ds|three-?d-?s|/acs\b|\bacs\.", re.I)   # a bank's challenge frame (hCaptcha's "challenge" isn't one)
DONE = re.compile(r"thank you|order (is )?confirmed|order number|payment (was )?successful|we.ve received your order", re.I)
FAILED = re.compile(r"declin|unsuccessful|insufficient|went wrong|please wait|processing (?:your |the )?payment|try (?:again|another card)"
                    r"|(?:unable to|can ?not|could not|can['’]?t|couldn['’]?t) (?:take|process|complete|authori[sz]e)"
                    r"|\b(?:payment|card|transaction|order)\b[^.\n]{0,40}\b(?:fail|refused|rejected|error|cancell?ed"
                    r"|(?:(?:was|has|could|did) not|(?:wasn|hasn|couldn|didn)['’]?t) (?:be |been )?(?:go|taken|processed|completed|successful|authori[sz]ed|accepted|placed))", re.I)


# Runs in the browser's world, not the page's ("mw:"): there, a hostile page's scripts can redefine what this uses, so
# that the check passes or the value leaks. The page still sees the events, if they're made with createEvent.
SET = """([selector, v, host]) => {
    if (location.hostname !== host) throw new Error("moved");   // the shop can point its frame elsewhere
      // no keyboard, no focus: a shop script that moves the focus catches nothing
    const e = document.querySelector(selector);
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, v);
    for (const t of ["input", "change"]) {
        const event = document.createEvent("Event");
        event.initEvent(t, true, false);
        e.dispatchEvent(event);
    }
}"""


class Stop(Exception):
    pass


def say(**msg):
    print(json.dumps(msg), flush=True)


def host(url):
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def provider_of(h, providers):
    return next((p for p in providers if h == p or h.endswith("." + p)), None)


def repeats(text):
    """Whether it mentions paying again later. A newsletter's button that only says "Subscribe" doesn't count."""
    if re.search(r"newsletter|mailing list", text, re.I):
        text = re.sub(r"(?im)^\s*subscribe\s*$", "", text)
    return bool(RECURRING.search(text))


def totals_in(text):
    """Every total the page shows, as (symbol, amount)."""
    found, rows = set(), [row.strip() for row in text.splitlines() if row.strip()]
    bare = [bool(AMOUNT.fullmatch(row)) for row in rows] + [False, False]
    for i, row in enumerate(rows):
        if not re.search(r"\btotal\b", row, re.I) or re.search(r"sub-?total", row, re.I):
            continue
        prices = AMOUNT.findall(row)
        # The amount can be on the next line. Not if labels and amounts are in columns: then it's another row's.
        if not prices and bare[i + 1] and not bare[i + 2] and not (i and re.search(
                r"^(sub-?total|delivery|shipping|postage|vat|tax|discount)\b[^\d]*$", rows[i - 1], re.I)):
            prices = AMOUNT.findall(rows[i + 1])
        found |= {(symbol, amount.replace(",", "")) for symbol, amount in prices}
    return found


def another_price(words, symbol, amount):
    """Whether a button's words show any other amount or currency than the total's."""
    for before, number, after in PRICE.findall(words):
        money = before or after
        if not money and not re.search(r"\.\d{2}$", number):
            continue   # "Pay for 2 items"
        if float(number.replace(",", "")) != float(amount) or money and SYMBOL.get(money.lower(), money) != symbol:
            return True
    return False


def read(page, providers, allow_http=False):
    """What the owner is asked about, read from the page itself. Stops rather than guess."""
    if urllib.parse.urlsplit(page.url).scheme != "https" and not allow_http:   # allow_http: tests only
        raise Stop("the payment page isn't https")
    if provider_of(host(page.url), providers):
        raise Stop("the whole page is the payment provider's (a hosted payment page): not handled yet")
    frames = [f for f in page.frames if f != page.main_frame and f.locator(ANY_CARD).count()]   # split fields: several frames
    if not frames:
        raise Stop("no card field on this page")
    hosts = {host(f.url) for f in frames}
    names = {provider_of(h, providers) for h in hosts}
    if None in names or len(names) != 1:
        raise Stop(f"card fields from {', '.join(sorted(hosts))}, not a listed payment provider")
    if page.main_frame.locator(f"{ANY_CARD}, input[autocomplete^='cc-'], input[name*='card' i]").count():
        raise Stop("card fields on the shop's own page, where every script on it can read them")
    text = page.locator("body").inner_text()
    if any(repeats(t) for t in (text, *(f.locator("body").inner_text() for f in frames))):
        raise Stop("the page mentions a subscription, trial or repeat payment")
    totals = totals_in(text)
    if len(totals) != 1:
        raise Stop("can't read one total on the page" if not totals else "the page shows more than one total")
    (symbol, amount), = totals
    # The provider's own frame can hold the pay button too, as Worldpay's and Opayo's do.
    buttons = [b for f in [page.main_frame, *frames] for b in f.get_by_role("button").all()   # includes <input type=submit>
               if b.is_visible() and PAY.search(label(b)) and not NOT_PAY.search(label(b))]
    if len(buttons) != 1:
        raise Stop("no pay button" if not buttons else "more than one pay button")
    if another_price(label(buttons[0]), symbol, amount):
        raise Stop("the pay button shows another amount than the total")
    return {"origin": host(page.url), "provider": names.pop(), "total": amount, "currency": CURRENCY[symbol]}, frames, buttons[0]


def label(el):
    return (el.inner_text() if el.evaluate("e => e.tagName") != "INPUT" else el.get_attribute("value") or "").strip()


def untick_saves(page, frames):
    """By accessible name, so aria-labelledby and custom checkboxes count too."""
    for frame in [page.main_frame, *frames]:
        for box in frame.get_by_role("checkbox", name=SAVE).all():
            if box.is_checked():
                box.uncheck()
                if box.is_checked():
                    raise Stop("couldn't untick a box that would save the card at the shop")


def put(frame, selector, value, providers):
    """Into a listed provider's page only, checked here and again in the page at the moment the value is set."""
    h = host(frame.url)
    if not provider_of(h, providers):
        raise Stop(f"the card frame moved to {h}, not a listed payment provider")
    frame.evaluate(SET, [selector, value, h])


def fill(frames, card, providers):
    """Set each value on its own element, never by typing (keys go wherever the focus is, and the shop can move it),
    then check that it landed there."""
    for key, selector in FIELDS.items():
        found = [f for f in frames if f.locator(selector).count()]
        if len(found) != 1 or found[0].locator(selector).count() != 1:
            raise Stop(f"can't find exactly one {key} field")
        value = card[key].replace(" ", "").replace("/", "")   # expiry is stored as MM/YY
        put(found[0], selector, value, providers)
        if re.sub(r"\D", "", found[0].locator(selector).input_value()) != value:
            raise Stop(f"the {key} field didn't take the value")
    for f in frames:
        if f.locator(POSTCODE).count() == 1 and card.get("postcode"):
            put(f, POSTCODE, card["postcode"], providers)


def lines(page):
    return {line.strip() for line in page.locator("body").inner_text(timeout=2000).splitlines()}


def till(start):
    from playwright.sync_api import sync_playwright
    providers, allow_http = [p.lower() for p in start["providers"]], bool(start.get("allow_http"))
    with sync_playwright() as pw:
        browser = getattr(pw, start["engine"]).connect(start["ws"])
        # Our own context: no other client can see it. no_viewport, because Camoufox can hang when told to resize.
        ctx = browser.new_context(storage_state=start["state"], no_viewport=True)
        try:
            page = ctx.new_page()
            page.goto(start["url"], wait_until="load")
            page.wait_for_timeout(1500)   # card frames load after the page
            try:
                reading = read(page, providers, allow_http)[0]
            except Stop as e:
                return say(stop=str(e))
            say(reading=reading)
            card = json.loads(sys.stdin.readline() or "{}").get("card")
            if not card:
                return say(stop="not approved")
            try:
                again, frames, _ = read(page, providers, allow_http)
                if again != reading:
                    raise Stop("the page changed after the approval")
                untick_saves(page, frames)
                say(typing=True)   # from here on it may pay, whatever happens
                fill(frames, card, providers)
                del card
                again, frames, button = read(page, providers, allow_http)
                if again != reading:
                    raise Stop("the page changed while the card was set")
                untick_saves(page, frames)   # save prompts can appear once a card is in
                pay = button.element_handle()   # this element, not whatever matches the locator later
                if not PAY.search(label(pay)) or NOT_PAY.search(label(pay)):
                    raise Stop("the pay button changed")
            except Stop as e:
                return say(stop=str(e))
            before, already = {f.url for f in page.frames}, lines(page)   # "Thank you for visiting" isn't an order
            pay.click(timeout=15_000)   # once: never again, whatever happens next
            bank, seen, end = False, False, time.monotonic() + 45
            while time.monotonic() < end:
                page.wait_for_timeout(500)
                try:
                    # Banks often check without asking, so a 3-D Secure frame alone doesn't settle it.
                    bank = bank or any(THREE_DS.search(f.url) for f in page.frames if f.url not in before)
                    new = "\n".join(lines(page) - already)
                    # "Payment declined" can come with a thank-you in the footer. Seen twice, as a page fills in bit by bit.
                    thanked = bool(DONE.search(new)) and not FAILED.search(new)
                    if thanked and seen:
                        return say(done="clicked", confirmed=True)
                    seen = thanked
                except Exception:
                    continue   # mid-navigation: look again
            say(done="clicked", confirmed=False, **({"why": "the bank wants 3-D Secure in the browser"} if bank else {}))
        finally:
            ctx.close()


def main():
    try:
        till(json.loads(sys.stdin.readline()))
    except BaseException as e:   # its type only: a message could hold what was typed
        say(stop=f"the till failed ({type(e).__name__})")


if __name__ == "__main__":
    main()
