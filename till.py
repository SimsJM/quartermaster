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
EVERY = r"(?:day|week|fortnight|month|quarter|year)"
RECURRING = re.compile(rf"per (?:\d+ )?(?:week|month|quarter|year|annum)s?\b|/\s?(?:mo|mth|month|wk|week|yr|year)\b|monthly|annually|(?:every|each) (?:\w+ )?(?:week|fortnight|month|quarter|year)s?\b"
                       rf"|every \d+ {EVERY}s?|(?:[£$€]\s?[\d.,]+|\d\s?(?:GBP|EUR|USD))\s?(?:(?:a|per|each|every) {EVERY}|p/?[mwy]\b|weekly|yearly)|(?:billed|charged|paid|pay|renews?) (?:weekly|yearly)"
                       r"|(?:weekly|yearly) (?:plan|payment|membership|charge)|(?:until you|at any time|any ?time)\W+cancel|cancel (?:at )?any ?time"
                       r"|\brenew(?:s|al|ed)\b|auto-?renew|recurring|free trial|subscription"
                       r"|subscribe(?! (?:to|for)\b[^.£$€\n]{0,40}(?:newsletter|e-?mails?|mailing list))", re.I)
AMOUNT = re.compile(r"([£$€])\s?(\d{1,3}(?:,\d{3})*(?:\.\d{2})|\d+\.\d{2})(?![.,]?\d)")   # not the start of "€1.250,00"
TOTAL = re.compile(r"\b(?:total|to pay|(?:amount|balance) due|payable)\b", re.I)
NOT_TOTAL = re.compile(r"sub-?total|\bexcl|total (?:savings?|saved|discounts?|vat|tax)|(?:vat|tax|delivery|shipping|postage|discounts?|savings?|items?) total", re.I)
WITH_VAT = re.compile(r"\(\s*inc[^)\n]*\b(?:vat|tax)\b[^)\n]*\)", re.I)   # "Total £24.99 (includes £4.17 VAT)"
OFFER = re.compile(r"(?:over|above|was|rrp|spend|save|worth|up to|orders of)\W*$", re.I)   # "Free delivery over £50"
MONEY = re.compile(r"£|€|\$|(?<![a-z])(?:GBP|EUR|USD|CHF|SEK|NOK|DKK|PLN|CAD|AUD|NZD|JPY|pounds|euros|dollars)(?![a-z])", re.I)
ANY_PRICE = re.compile(rf"(?:{MONEY.pattern})\s?(\d[\d,]*(?:\.\d+)?)|(\d[\d,]*(?:\.\d+)?)\s?(?:{MONEY.pattern})", re.I)
SYMBOL = {"gbp": "£", "pounds": "£", "eur": "€", "euros": "€", "usd": "$", "dollars": "$"}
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
# Not a bare "thank you": a footer can say that under "Payment declined".
DONE = re.compile(r"(?:thank you|thanks) for (?:your |the )?(?:order|purchase|payment)|order (?:is |has been |was )?(?:confirmed|placed|received|complete)"
                  r"|payment (?:was |is )?(?:successful|received|complete)|(?:have|['’]ve) received your (?:order|payment)", re.I)
FAILED = re.compile(r"declin|unsuccessful|insufficient|went wrong|please wait|pending|awaiting payment|been able to|not charged|blocked|problem with your payment|(?:authentication|verification) failed|processing (?:your |the )?payment|try (?:again|another card)"
                    r"|(?:unable to|can ?not|could not|can['’]?t|couldn['’]?t) (?:take|process|complete|authori[sz]e)"
                    r"|\b(?:payment|card|transaction|order)\b[^.\n]{0,40}\b(?:fail|expired|not (?:completed?|accepted|approved?|successful|authori[sz]ed|taken|processed)|refused|rejected|error|cancell?ed"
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
    bare = [bool(AMOUNT.fullmatch(row.lstrip("-−– "))) for row in rows] + [False, False]
    for i, row in enumerate(rows):
        if TOTAL.search(row) and not NOT_TOTAL.search(row):
            # The amount can be on the next line. If more follow, labels and amounts are in columns: it's another row's.
            prices = AMOUNT.findall(row) or (AMOUNT.findall(rows[i + 1]) if bare[i + 1] and not bare[i + 2] else [])
            found |= {(symbol, amount.replace(",", "")) for symbol, amount in prices}
    return found


def on_button(words, totals):
    """Which total a pay button names, or None if it shows no price. Any other number on it is a reason to stop."""
    words = re.sub(r"\b\d+ items?\b|\bending (?:in )?\d{4}\b", "", words)
    numbers = {float(n.replace(",", "")) for n in re.findall(r"\d[\d,]*(?:\.\d+)?", words)}
    money = {SYMBOL.get(m.lower(), m) for m in MONEY.findall(words)}
    if not numbers and not money:
        return None
    named = {t for t in totals if numbers == {float(t[1])} and money <= {t[0]}}
    if len(named) != 1:
        raise Stop("the pay button shows another amount than the total")
    return named.pop()


def the_total(text, words):
    """The one total to ask the owner about. A page can call a part of it "total", so anything unclear is a stop."""
    text, words = WITH_VAT.sub("", text), WITH_VAT.sub("", words)
    totals = totals_in(text)
    if not totals:
        raise Stop("can't read one total on the page")
    if named := on_button(words, totals):
        return named
    if len(totals) != 1:
        raise Stop("the page shows more than one total")
    (symbol, amount), = totals
    # With a discount, the subtotal is above the total.
    fine = re.compile(OFFER.pattern + (r"|sub-?total\W*$" if re.search(r"discount|voucher|promo|coupon|% off", text, re.I) else ""), re.I)
    if any(float((m[1] or m[2]).replace(",", "")) > float(amount) and not fine.search(text[max(0, m.start() - 15):m.start()]) for m in ANY_PRICE.finditer(text)):
        raise Stop("the page shows a price above the total, and the pay button doesn't say which it is")
    return symbol, amount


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
    # The provider's own frame can hold the pay button too, as Worldpay's and Opayo's do.
    buttons = [b for f in [page.main_frame, *frames] for b in f.get_by_role("button").all()   # includes <input type=submit>
               if b.is_visible() and PAY.search(label(b)) and not NOT_PAY.search(label(b))]
    if len(buttons) != 1:
        raise Stop("no pay button" if not buttons else "more than one pay button")
    symbol, amount = the_total(text, label(buttons[0]))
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
