#!/usr/bin/env python3
"""till.py against a real browser: Camoufox in Playwright server mode, Stripe Elements in test mode, local test shops.

Needs Playwright and camoucat (Scout's browser), and the internet for js.stripe.com; skips without them. No real card:
Stripe's docs test key and the test card 4242 4242 4242 4242. From a checkout: python -I tests/test_till.py till.py
"""
import concurrent.futures, functools, http.server, json, os, re, subprocess, sys, threading, urllib.parse
try:
    import camoucat, playwright   # noqa: F401
except ImportError:
    sys.exit(print("till test skipped: needs playwright and camoucat") or 0)

TILL, SHOP = os.path.abspath(sys.argv[1]), os.path.join(os.path.dirname(os.path.abspath(__file__)), "till-shop")
RESULTS = []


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
browser = subprocess.Popen([sys.executable, "-c", "from camoucat.server import launch_server; launch_server(headless=True, main_world_eval=True)"],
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
    assert "reading" in first and "another amount" in second.get("stop", "") and not results("changes.html"), (first, second)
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


CASES = [pay, deny, changes, steal_focus, no_confirmation, pay_in_frame, split, swap_frame, polite_shop, quiet_bank,
         functools.partial(stops, "frame-amount.html", "another amount", providers=("127.0.0.1",)),
         functools.partial(stops, "frame-monthly.html", "subscription", providers=("127.0.0.1",)),
         functools.partial(stops, "two-buttons.html", "more than one pay button"),
         functools.partial(stops, "monthly.html", "subscription"),
         functools.partial(stops, "not-a-provider.html", "not a listed payment provider"),
         functools.partial(stops, "card-on-shop.html", "shop's own page"),
         functools.partial(stops, "ok.html?http", "isn't https", allow_http=False),
         functools.partial(stops, "ok.html?hosted", "hosted payment page", providers=("js.stripe.com", "localhost"))]
try:
    with concurrent.futures.ThreadPoolExecutor(4) as pool:   # a till is a process of its own with its own context
        for case, done in [(c, pool.submit(c)) for c in CASES]:
            print(f"{getattr(case, '__name__', 'stop')}: {done.result()}", flush=True)
    print("till ok")
finally:
    browser.terminate()
    for s in servers:
        s.shutdown()
