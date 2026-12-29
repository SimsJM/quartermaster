#!/usr/bin/env python3
"""till.py against a real browser: Camoufox in Playwright server mode, Stripe Elements in test mode, local test shops.

Needs Playwright and camoucat (Scout's browser), and the internet for js.stripe.com; skips without them. No real card:
Stripe's docs test key and the test card 4242 4242 4242 4242. From a checkout: python -I tests/test_till.py till.py
"""
import concurrent.futures, functools, http.server, importlib.util, json, os, re, subprocess, sys, threading, urllib.parse
try:
    import camoucat, playwright   # noqa: F401
except ImportError:
    sys.exit(print("till test skipped: needs playwright and camoucat") or 0)

TILL, SHOP = os.path.abspath(sys.argv[1]), os.path.join(os.path.dirname(os.path.abspath(__file__)), "till-shop")
RESULTS = []
spec = importlib.util.spec_from_file_location("till", TILL)
code = importlib.util.module_from_spec(spec)
spec.loader.exec_module(code)


class Shop(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=SHOP, **k)

    def do_GET(self):
        if self.path.startswith("/result"):
            page = urllib.parse.urlsplit(self.headers.get("Referer", ""))
            RESULTS.append((page.path + (page.query and "?" + page.query), dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))))
            self.send_response(204)
            return self.end_headers()
        super().do_GET()

    def log_message(self, *a):
        pass


servers = [http.server.ThreadingHTTPServer(("127.0.0.1", p), Shop) for p in (18765, 18766)]
for s in servers:
    threading.Thread(target=s.serve_forever, daemon=True).start()
browser = subprocess.Popen([sys.executable, "-c", "from camoucat.server import launch_server; launch_server(headless=True)"],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
ws = next(re.sub(r"\x1b\[[0-9;]*m", "", m.group(1)) for line in browser.stdout if (m := re.search(r"(ws://\S+)", line)))
CARD = {"number": "4242424242424242", "expiry": "12/34", "cvv": "123", "postcode": ""}


def run(page, approve=True, providers=("js.stripe.com",), allow_http=True):
    till = subprocess.Popen([sys.executable, "-I", TILL], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    till.stdin.write(json.dumps({"ws": ws, "engine": "firefox", "state": {"cookies": [], "origins": []}, "url": f"http://localhost:18765/{page}",
                                 "providers": list(providers), "allow_http": allow_http}) + "\n")
    till.stdin.flush()
    first = json.loads(till.stdout.readline())
    if "reading" not in first:
        till.wait()
        return first, None
    if page == "changes.html":
        threading.Event().wait(6)   # the page changes its total after the owner looked
    till.stdin.write(json.dumps({"card": CARD} if approve else {"cancel": True}) + "\n")
    till.stdin.flush()
    second = [json.loads(line) for line in till.stdout]   # {"typing"} first when it types the card
    till.wait()
    return first, second[-1]


def results(page):
    """What the shop's page, or a frame's, told the shop. The runs share one browser, so each is told apart by its address."""
    return [r for path, r in RESULTS if path == "/" + page]


def pay():
    first, second = run("ok.html")
    assert first == {"reading": {"origin": "localhost", "provider": "js.stripe.com", "total": "12.50", "currency": "GBP"}}, first
    assert second == {"done": "clicked", "confirmed": True}, second
    assert results("ok.html") == [{"pm": "4242", "save": "false"}], RESULTS   # Stripe accepted the card; the save box was unticked
    return "read shop, provider and total; card set in Stripe's frame; save-card box unticked; paid once"


def deny():
    assert run("ok.html?deny", approve=False)[1] == {"stop": "not approved"} and not results("ok.html?deny")
    return "no card, nothing paid"


def changes():
    first, second = run("changes.html")
    assert "reading" in first and "changed after the approval" in second.get("stop", "") and not results("changes.html"), (first, second)
    return "total changed after the approval, so no card typed and nothing paid"


def steal_focus():
    _, second = run("steal-focus.html")
    assert "done" in second and not any("stolen" in r for _, r in RESULTS), (second, RESULTS)
    return "the shop's focus trick caught nothing"


def no_confirmation():
    assert run("no-confirmation.html")[1] == {"done": "clicked", "confirmed": False}
    return "clicked, no confirmation seen, so Quartermaster hands over"


def pay_in_frame():
    first, second = run("pay-in-frame.html", providers=("127.0.0.1",))
    assert second == {"done": "clicked", "confirmed": True} and results("provider-pay.html") == [{"frame": "16,4,3"}], (first, second, RESULTS)
    return "card and pay button both in the provider's frame; paid once"


def split():
    first, second = run("split.html", providers=("127.0.0.1",))
    assert sorted(r["split"] for _, r in RESULTS if "split" in r) == ["cvv3", "expiry4", "number16"], RESULTS
    assert second["confirmed"] is False and "3-D Secure" in second["why"], (first, second)
    return "number, expiry and code in three frames; the bank's check is handed over"


def swap_frame():
    first, second = run("swap-frame.html", providers=("127.0.0.1",))
    assert "reading" in first and "stop" in second and not any("thief" in r for _, r in RESULTS), (first, second, RESULTS)
    return f"the shop moved the card frame to its own page after the approval, and got nothing ({second['stop']})"


def words():
    """What the till makes of a page's words, without a browser."""
    for text in ("Then £9.99 every month. Renews automatically", "you subscribe to Coffee Club Plus with weekly updates, billed every 4 weeks",
                 "£5/mo", "£5 per week", "£9.99 a month until you cancel", "each month", "every 28 days", "£5 p/m", "£5 weekly", "billed yearly", "Cancel anytime", "per 4 weeks", "£5/mth", "9.99 GBP a month", "Subscribe", "Subscribe to our offers box", "Start your free trial", "annual renewal"):
        assert code.repeats(text), text
    for text in ("Subscribe to our newsletter", "Newsletter\nyour@email\nSubscribe\n", "Made with renewable energy", "Delivered in a week", "Open every day", "Our weekly deals", "Subscribe for email offers"):
        assert not code.repeats(text), text
    for text in ("Payment failed. Your card was declined", "We were unable to take payment", "Processing your payment", "Your payment did not go through",
                 "Your payment wasn't successful", "Order cancelled", "Something went wrong",
                 "There was a problem with your payment", "Payment not completed", "Card not accepted", "Your card has expired", "Authentication failed"):
        assert code.FAILED.search(text), text
    for text in ("If there is a problem with your order, contact us", "Didn't get an email?", "We're processing your order", "To cancel your order, call us",
                 "Has your order not arrived?", "We couldn't be happier"):
        assert not code.FAILED.search(text), text
    for text in ("Thank you for shopping with us", "Order number 4411. Payment was not approved", "Order received. Payment pending", "Order received. Awaiting payment",
                 "Order received. We haven't been able to take payment"):
        assert not code.DONE.search(text) or code.FAILED.search(text), text
    for text in ("Thank you for your order", "Your order is confirmed", "We've received your order", "Payment successful"):
        assert code.DONE.search(text) and not code.FAILED.search(text), text
    def total(text, button="Pay now"):
        try:
            return "".join(code.the_total(text, button))
        except code.Stop:
            return None
    for text in ("Total £12.50", "Total\n\n£12.50\nPay now", "Subtotal\n£10.00\nDelivery\n£2.50\nTotal\n£12.50", "Total\t£12.50", "Order total (inc VAT)\n£12.50",
                 "Total £12.50\nFree delivery over £50.00", "Was £20.00\nTotal £12.50", "Total savings £5.00\nTo pay £12.50", "Total excl. VAT £10.42\nTotal £12.50",
                 "Total £12.50 (includes £2.08 VAT)", "Subtotal £15.00\nDiscount -£2.50\nTotal £12.50", "Subtotal\n£15.00\nVoucher\n-£2.50\nTotal\n£12.50"):
        assert total(text) == "£12.50", text
    for text in ("Subtotal\nDelivery\nTotal\n£10.00\n£2.50\n£12.50", "Subtotal\nTotal\n£10.00\nwith VAT\n£12.50", "Total\nsee below\n£12.50",
                 "Total £20.00\nDelivery £4.99\nTo pay £24.99", "Total £20.00\nDelivery £4.99\nYou will be charged £24.99", "Total: €1.250,00",
                 "Items\nGift wrap\nTotal\n£20.00\nFree\n£22.00", "Total £12.50\nTotal £15.00", "£12.50",
                 "VAT total £4.17\nTotal £25", "Delivery total £4.99\nOrder total £25", "Total £4.17\nYou pay GBP 25", "Total £4.17\nYou pay 25 GBP",
                 "Subtotal £15.00\nTotal £12.50", "Items\nDiscount\nTotal\n£15.00\n-£2.50\n£12.50"):
        assert total(text) is None, text   # which one is the total?
    assert total("Total £20.00\nDelivery £4.99\nTo pay £24.99", "Pay £24.99") == "£24.99", "the button settles it"
    assert total("Total £20.00\nDelivery £4.99\nGrand sum £24.99", "Pay £24.99") is None
    for text in ("Pay £12.50", "Pay now", "PAY 12.50 GBP", "Pay for 2 items", "Pay GBP12.50", "Pay £12.50 with card ending 4242", "Pay £12.50 (inc. £2.08 VAT)"):
        assert total("Total £12.50", text) == "£12.50", text
    for text in ("Pay €12.50", "Pay £99", "Pay 12.50 EUR", "Pay £1250", "Pay 99", "Pay $12.50", "Pay GBP99", "Pay EUR12.50", "Pay CHF 99", "Pay £12.50 then £9"):
        assert total("Total £12.50", text) is None, text
    assert total("Total £1,250.00", "Pay £1250") == "£1250.00"
    for text, ok in (("Pay with Stripe", True), ("Pay with American Express", True), ("Pay £12.50 with Revolut", False), ("Pay with gift card", False)):
        assert bool(code.PAY.search(text) and not code.NOT_PAY.search(text)) is ok, text
    return "subscriptions, totals, prices on buttons, failed payments"


def page_tricks():
    """The till's check runs where the page's own scripts can't change it. The race itself is a matter of milliseconds."""
    from playwright.sync_api import Error, sync_playwright
    with sync_playwright() as pw:
        ctx = pw.firefox.connect(ws).new_context(no_viewport=True)
        page = ctx.new_page()
        page.goto("http://localhost:18765/hooks.html")
        field = page.locator("input")
        try:
            page.evaluate(code.SET, [code.FIELDS["number"], CARD["number"], "127.0.0.1"])
            raise AssertionError("the card went to a host that isn't the provider's")
        except Error as e:
            assert "moved" in str(e), e
        # The page reports what it caught through its title, as the till can't see its variables.
        page.add_script_tag(content="document.title = JSON.stringify(got)")
        assert page.title() == "[]" and field.input_value() == "", page.title()
        ctx.close()
    return "a page that redefines the browser's functions neither passes the check nor sees the card"


def declined():
    first, second = run("declined.html", providers=("127.0.0.1",))
    assert first["reading"]["total"] == "1250.00" and second == {"done": "clicked", "confirmed": False}, (first, second)
    return "a declined card with a thank-you in the footer isn't paid; a comma and a newsletter don't stop the shop"


def polite_shop():
    assert run("polite-shop.html", providers=("127.0.0.1",))[1] == {"done": "clicked", "confirmed": False}
    return "a thank-you that was there before the click isn't a confirmation"


def quiet_bank():
    assert run("quiet-bank.html", providers=("127.0.0.1",))[1] == {"done": "clicked", "confirmed": True}
    return "a bank's check that nobody has to answer, then paid"


def stops(page, why, **kw):
    first, _ = run(page, **kw)
    assert why in first.get("stop", ""), (page, kw, first)
    return f"{page} {kw or ''}: stopped before asking ({first['stop']})"


CASES = [no_confirmation, split, declined, polite_shop,   # first, as these wait 45 seconds for a confirmation
         words, pay, deny, changes, steal_focus, pay_in_frame, swap_frame, page_tricks, quiet_bank,
         functools.partial(stops, "frame-amount.html", "another amount", providers=("127.0.0.1",)),
         functools.partial(stops, "frame-monthly.html", "subscription", providers=("127.0.0.1",)),
         functools.partial(stops, "button-99.html", "another amount", providers=("127.0.0.1",)),
         functools.partial(stops, "button-gbp.html", "another amount", providers=("127.0.0.1",)),
         functools.partial(stops, "button-euro.html", "another amount", providers=("127.0.0.1",)),
         functools.partial(stops, "button-revolut.html", "no pay button", providers=("127.0.0.1",)),
         functools.partial(stops, "two-buttons.html", "more than one pay button"),
         functools.partial(stops, "monthly.html", "subscription"),
         functools.partial(stops, "not-a-provider.html", "not a listed payment provider"),
         functools.partial(stops, "card-on-shop.html", "shop's own page"),
         functools.partial(stops, "ok.html?http", "isn't https", allow_http=False),
         functools.partial(stops, "ok.html?hosted", "hosted payment page", providers=("js.stripe.com", "localhost"))]
try:
    with concurrent.futures.ThreadPoolExecutor(5) as pool:   # a till is a process of its own with its own context
        for case, done in [(c, pool.submit(c)) for c in CASES]:
            print(f"{getattr(case, '__name__', 'stop')}: {done.result()}", flush=True)
    print("till ok")
finally:
    browser.terminate()
    for s in servers:
        s.shutdown()
