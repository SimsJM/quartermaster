#!/usr/bin/env python3
"""till.py against a real browser: Camoufox in Playwright server mode, Stripe Elements in test mode, local test shops.

Needs Playwright and camoucat (Scout's browser), and the internet for js.stripe.com; skips without them. No real card:
Stripe's docs test key and the test card 4242 4242 4242 4242. From a checkout: python -I tests/test_till.py till.py
"""
import functools, http.server, json, os, re, subprocess, sys, threading, urllib.parse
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
            RESULTS.append(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query)))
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
    second = [json.loads(line) for line in till.stdout]   # {"clicking"} first when it clicks
    till.wait()
    return first, second[-1] if second[-1:] != [{"clicking": True}] else second[0]


try:
    first, second = run("ok.html")
    assert first == {"reading": {"origin": "localhost", "provider": "js.stripe.com", "total": "12.50", "currency": "GBP"}}, first
    assert second == {"done": "clicked", "confirmed": True}, second
    assert RESULTS[-1] == {"pm": "4242", "save": "false"}, RESULTS   # Stripe accepted the card; the save box was unticked
    print("pay: read shop, provider and total; card set in Stripe's frame; save-card box unticked; paid once")
    n = len(RESULTS)
    assert run("ok.html", approve=False)[1] == {"stop": "not approved"} and len(RESULTS) == n
    print("deny: no card, nothing paid")
    for page, why in (("two-buttons.html", "more than one pay button"), ("monthly.html", "subscription"),
                      ("not-a-provider.html", "not a listed payment provider")):
        first, _ = run(page)
        assert why in first.get("stop", ""), (page, first)
        print(f"{page}: stopped before asking ({first['stop']})")
    first, second = run("changes.html")
    assert "reading" in first and "changed" in second.get("stop", "") and len(RESULTS) == n, (first, second)
    print("changes.html: total changed after the approval, so no card typed and nothing paid")
    first, second = run("steal-focus.html")
    assert not any("stolen" in r for r in RESULTS), RESULTS
    print(f"steal-focus.html: the shop's focus trick caught nothing ({second})")
    first, second = run("no-confirmation.html")
    assert second == {"done": "clicked", "confirmed": False}, second
    print("no-confirmation.html: clicked, no confirmation seen, so Quartermaster hands over")
    for page, kw, why in (("card-on-shop.html", {}, "shop's own page"), ("ok.html", {"allow_http": False}, "isn't https"),
                          ("ok.html", {"providers": ("js.stripe.com", "localhost")}, "hosted payment page")):
        first, _ = run(page, **kw)
        assert why in first.get("stop", ""), (page, kw, first)
        print(f"{page} {kw or ''}: stopped before asking ({first['stop']})")
    print("till ok")
finally:
    browser.terminate()
    for s in servers:
        s.shutdown()
