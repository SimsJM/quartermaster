#!/usr/bin/env python3
"""Round-trip test of the vault's web page over real HTTPS, with a throwaway config. Needs openssl on PATH.
From a checkout: python -I tests/test_ui.py quartermaster.py
"""
import http.client, importlib.util, os, re, socket, ssl, subprocess, sys, tempfile, threading, time, types, urllib.parse

spec = importlib.util.spec_from_file_location("quartermaster", sys.argv[1])
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
tmp = tempfile.mkdtemp()
V.ETC, V.CONFIG, V.DETAILS, V.LOG, V.LOCKED = tmp, f"{tmp}/config.json", f"{tmp}/details.json", f"{tmp}/log", f"{tmp}/locked"
PORT, ORIGIN, PW = 18444, "https://127.0.0.1:18444", "correct horse battery"
V.save(V.CONFIG, {"host": "127.0.0.1", "ui_port": PORT, "ui_allow_from": ["127.0.0.0/8"], "ui_cert": f"{tmp}/cert.pem", "ui_key": f"{tmp}/key.pem",
                  "ui": {"password": V.hash_password(PW), "session_key": os.urandom(32).hex()}})
assert V.ui_cert() and not V.ui_cert()   # made once, kept while current
text = subprocess.run(["openssl", "x509", "-in", f"{tmp}/cert.pem", "-noout", "-text"], capture_output=True, text=True).stdout
assert "TLS Web Server Authentication" in text and "IP Address:127.0.0.1" in text and "Permitted" in text and "CA:TRUE, pathlen:0" in text, text
days = subprocess.run(["openssl", "x509", "-in", f"{tmp}/cert.pem", "-noout", "-checkend", str(826 * 86400)], capture_output=True).returncode
assert days == 1, "must expire within 825 days (Apple)"
print("page certificate: server use, this address only, 825 days")
V.save(V.DETAILS, {"plate": {"value": "AB12 CDE", "level": "open"}})
SENT = []
V.notify = lambda cfg, text: SENT.append(text)
threading.Thread(target=V.ui, daemon=True).start()
for _ in range(50):
    try:
        socket.create_connection(("127.0.0.1", PORT), 0.2).close()
        break
    except OSError:
        time.sleep(0.2)


CTX = ssl.create_default_context(cafile=f"{tmp}/cert.pem")


def req(method, path, fields=None, cookie=None, origin=ORIGIN):
    c = http.client.HTTPSConnection("127.0.0.1", PORT, context=CTX)
    h = {"Content-Type": "application/x-www-form-urlencoded"}
    if origin:
        h["Origin"] = origin
    if cookie:
        h["Cookie"] = f"av_session={cookie}"
    c.request(method, path, urllib.parse.urlencode(fields or {}), h)
    r = c.getresponse()
    global LAST
    LAST = r
    return r.status, r.read().decode(), r.getheader("Set-Cookie") or "", r.getheader("Content-Security-Policy") or ""


s, body, _, csp = req("GET", "/")
assert s == 200 and "Sign in" in body and "plate" not in body and "default-src 'none'" in csp, (s, body)
# Browsers send Origin: null on form posts when the page says Referrer-Policy: no-referrer (Fetch spec), which broke sign-in once
assert LAST.getheader("Referrer-Policy") not in ("no-referrer", None), LAST.getheader("Referrer-Policy")
print("not signed in: login page only")

s, body, _, _ = req("POST", "/login", {"password": "wrong"})
assert s == 401 and "Wrong password" in body
s, _, _, _ = req("POST", "/login", {"password": PW}, origin=None)
assert s == 403
s, _, _, _ = req("POST", "/login", {"password": PW}, origin="https://evil.example")
assert s == 403
print("wrong password 401; form from another site 403")

s, _, set_cookie, _ = req("POST", "/login", {"password": PW})
assert s == 303 and "av_session=" in set_cookie and "Secure" in set_cookie and "HttpOnly" in set_cookie and "samesite=strict" in set_cookie.lower(), set_cookie
COOKIE = set_cookie.split("av_session=", 1)[1].split(";", 1)[0]


def save(path, fields):
    """A save answers 303 to / (Post/Redirect/Get) with a one-read note cookie; follow it like a browser."""
    s, _, sc, _ = req("POST", path, fields, cookie=COOKIE)
    assert s == 303 and LAST.getheader("Location") == "/" and "av_note=" in sc, (s, sc)
    return req("GET", "/", cookie=f"{COOKIE}; av_note={sc.split('av_note=', 1)[1].split(';', 1)[0]}")
s, body, _, _ = req("GET", "/", cookie=COOKIE)
assert s == 200 and "plate" in body and "AB12" not in body, body
print("signed in: names shown, values never")

s, body, set_cookie, _ = save("/add", {"name": "passport", "value": "123456789", "level": "tap"})
assert "av_note=" in set_cookie and "Max-Age=0" in set_cookie   # the note is read once
s2, again, _, _ = req("GET", "/", cookie=COOKIE)
assert s2 == 200 and "Added passport" not in again   # a reload shows the page, sends nothing
assert s == 200 and "Added passport (tap)" in body and "New value" in body and "123456789" not in body and V.load(V.DETAILS)["passport"]["value"] == "123456789", body
s, body, _, _ = req("POST", "/add", {"name": "passport", "value": "OTHER", "level": "open"}, cookie=COOKIE)
assert "already exists" in body and V.load(V.DETAILS)["passport"]["value"] == "123456789"
s, _, _, _ = req("POST", "/update", {"name": "passport", "value": "EVIL", "level": "open"}, cookie=COOKIE, origin="https://evil.example")
assert s == 403 and V.load(V.DETAILS)["passport"]["value"] == "123456789"
for bad in ("!!!", "", "a" * 41):
    s, body, _, _ = req("POST", "/add", {"name": bad, "value": "x", "level": "open"}, cookie=COOKIE)
    assert "lower case" in body and len(V.load(V.DETAILS)) == 2, bad
s, body, _, _ = save("/add", {"name": " Alex\u2019s  E-mail ", "value": "x", "level": "open"})
assert "Added alexs-e-mail (open)" in body and V.load(V.DETAILS)["alexs-e-mail"]["value"] == "x", body
save("/delete", {"name": "alexs-e-mail", "confirm": "yes"})
s, body, _, _ = req("POST", "/add", {"name": "<script>", "value": "x", "level": "open"}, cookie=COOKIE)
assert "<script>" not in body and "script" in V.load(V.DETAILS), "saved as plain letters"
save("/delete", {"name": "script", "confirm": "yes"})
print("add: saved, value not echoed; duplicate refused; other-site post refused; names tidied, unusable ones refused")

s, body, _, _ = save("/update", {"name": "passport", "level": "open", "value": ""})
assert "Updated passport: open" in body and V.load(V.DETAILS)["passport"] == {"value": "123456789", "level": "open"}, body
s, body, _, _ = save("/update", {"name": "passport", "level": "tap", "value": "987654321"})
assert "new value" in body and "987654321" not in body and V.load(V.DETAILS)["passport"] == {"value": "987654321", "level": "tap"}, body
s, body, _, _ = req("POST", "/delete", {"name": "passport"}, cookie=COOKIE)
assert "tick" in body and "passport" in V.load(V.DETAILS)
s, body, _, _ = save("/delete", {"name": "passport", "confirm": "yes"})
assert "Deleted passport" in body and "passport" not in V.load(V.DETAILS)
print("update: blank value keeps it, a new one replaces it, never echoed; delete needs 'sure'")

s, body, _, _ = req("GET", "/", cookie=COOKIE)
for k in ("text", "card", "address", "contact", "passport", "licence"):
    assert f"id=k-{k}" in body and f"f-{k}" in body, k
assert "id=k-card checked" in body and ":has(#k-card:checked)" in body
assert "<script" not in body and "type=password" not in body and "placeholder='MMYY'" in body
hidden = re.findall(r"<div class=sec>.*?</div>", body)
assert len(hidden) == 6 and all("class=hid" in h and "spellcheck=false" in h and "aria-label='Show " in h and " checked" not in h for h in hidden), hidden
for k, t in V.TYPES.items():
    for key, _, _, secret, *_ in t["fields"]:
        assert (f"id={k}-{key} name={key} class=hid" in body) == secret, f"{k} {key}: hidden exactly when it's secret"
assert body.count("class=rule") == body.count(" pattern=") == 2 + sum(1 + len(t["fields"]) for t in V.TYPES.values()), "each box says its own rule"
assert body.count("inputmode=numeric") == 3, "card number, expiry and security code"
print("boxes: secret ones start hidden, each with its own Show; examples are greyed out")
print("add: a picker with one form per kind (Card, Address, Contact, Passport, Driving licence, Other)")
CARD = {"kind": "card", "name": "shop-card", "number": "4111 1111 1111 1111", "expiry": "0830", "cvv": "737", "postcode": "sw1a 1aa", "holder": ""}
s, body, _, _ = req("POST", "/add", {**CARD, "number": "4111 1111 1111 1112"}, cookie=COOKIE)
assert "id=k-card checked" in body, "after an error, the card form stays open"
number = re.search(r"<input id=card-number [^>]*>", body)[0]
assert body.count(" autofocus") == 1 and "autofocus" in number and "inputmode=numeric" in number, "the cursor goes to the wrong box"
assert body.index("id=card-n ") < body.index("check the digits") < body.index("Nothing you typed was kept") < body.index("id=card-number ") and body.count("role=alert") == 1, "the error is above the wrong box"
assert "4111" not in body and "SW1A 1AA" in body and "sw1a" not in body, "only the name comes back"
assert "check the digits" in body and "shop-card" not in V.load(V.DETAILS), body[-500:]
s, body, _, _ = req("POST", "/add", CARD, cookie=COOKIE)
assert s == 303 and V.load(V.DETAILS)["shop-card"]["value"]["number"] == "4111111111111111", (s, body)
s, body, _, _ = req("GET", "/", cookie=COOKIE)
assert "id=card-n name=name autocomplete=off placeholder='shopping-card' value='shopping-card'" in body, "a free name is filled in"
assert "ending 1111" in body and "08/30" in body and "4111111111111111" not in body and "737" not in body, body
s, body, _, _ = req("POST", "/update", {"name": "shop-card", "level": "open", "value": ""}, cookie=COOKIE)
assert V.load(V.DETAILS)["shop-card"]["level"] == "tap"
s, body, _, _ = req("POST", "/delete", {"name": "shop-card", "confirm": "yes"}, cookie=COOKIE)
assert "shop-card" not in V.load(V.DETAILS)
print("card: invalid refused; added; page shows only last 4 and expiry; can't be made open; delete works")
s, body, _, _ = save("/add", {"kind": "contact", "name": "contact", "full_name": "Alex Smith", "email": "alex@example.com", "phone": "07700 900123", "level": "tap"})
assert V.load(V.DETAILS)["contact"]["value"] == {"full_name": "Alex Smith", "email": "alex@example.com", "phone": "07700900123"}
assert "Contact · Alex Smith" in body and "value='alex@" not in body and "07700900123" not in body, "the page shows the name only"
assert body.index("action=/forgot") < body.index("</header>"), "Change password is in the top bar"
print("contact: checked, saved, and only the name is shown")
s, body, _, _ = req("POST", "/add", {"kind": "passport", "name": "passport2", "number": "123456789", "expiry": "14/03/2031",
                                     "nationality": "British", "holder": "", "level": "open"}, cookie=COOKIE)
assert "Name as printed" in body and "passport2" not in V.load(V.DETAILS), "a missing field is refused"

s, _, _, _ = req("POST", "/add", {"name": "x", "value": "y", "level": "open"}, cookie="1.forged")
assert s == 303 and LAST.getheader("Location") == "/?expired=1" and "x" not in V.load(V.DETAILS)
s, body, _, _ = req("GET", "/?expired=1")
assert "nothing was saved" in body and "Sign in" in body
for path, method in (("/nowhere", "GET"), ("/add", "GET")):
    s, body, _, csp = req(method, path, cookie=COOKIE)
    assert s in (404, 405) and "Open Quartermaster" in body and "default-src 'none'" in csp, (path, s)
s, _, set_cookie, _ = req("POST", "/logout", cookie=COOKIE)
assert "av_session=" in set_cookie and "Max-Age=0" in set_cookie, set_cookie
print("forged or ended session: nothing saved, and the sign-in page says so; unknown address: styled 404 with the same headers")
print("sign out clears the cookie")

for _ in range(V.MAX_FAILS):   # the sign-in above reset the count
    req("POST", "/login", {"password": "wrong"})
s, body, _, _ = req("POST", "/login", {"password": PW})
assert s == 429 and "Too many" in body, (s, body)
print(f"{V.MAX_FAILS} wrong passwords: locked, even for the right one")

def fail_notify(cfg, text):
    raise RuntimeError("bot down")
V.notify = fail_notify
s, body, _, _ = req("POST", "/forgot")
assert s == 503 and "notice bot" in body
V.notify = lambda cfg, text: SENT.append(text)
s, body, _, _ = req("POST", "/forgot")
assert s == 200 and "6-digit code" in body
CODE = re.search(r"code: (\d{6})", SENT[-1]).group(1)
assert CODE not in V.log_text()
sent = len(SENT)
s, body, _, _ = req("POST", "/forgot")
assert "less than 10 minutes" in body and len(SENT) == sent
NEW = "a brand new passphrase"
s, body, _, _ = req("POST", "/reset", {"code": CODE, "password": NEW, "again": NEW + "x"})
assert "don't match" in body
s, body, _, _ = req("POST", "/reset", {"code": CODE, "password": "short", "again": "short"})
assert "12 characters" in body
wrong = "000000" if CODE != "000000" else "111111"
for _ in range(V.CODE_TRIES):
    s, body, _, _ = req("POST", "/reset", {"code": wrong, "password": NEW, "again": NEW})
    assert s == 401 and "Wrong code" in body
s, body, _, _ = req("POST", "/reset", {"code": CODE, "password": NEW, "again": NEW})
assert s == 400 and "No code is active" in body, (s, body)
print("reset: bot down 503; one code per 10 minutes; mismatch and short refused; 5 wrong codes kill it")

real = time.time
V.time = types.SimpleNamespace(time=lambda: real() + V.CODE_SECONDS + 1)   # 10 minutes later
s, body, _, _ = req("POST", "/forgot")
CODE = re.search(r"code: (\d{6})", SENT[-1]).group(1)
s, body, _, _ = req("POST", "/reset", {"code": CODE, "password": NEW, "again": NEW})
assert s == 200 and "Password set" in body and "changed" in SENT[-1], (s, body)
s, _, _, _ = req("POST", "/login", {"password": PW})
assert s == 401
s, _, set_cookie, _ = req("POST", "/login", {"password": NEW})
assert s == 303 and "av_session=" in set_cookie
s, body, _, _ = req("GET", "/", cookie=COOKIE)
assert "Sign in" in body and "plate" not in body   # the old session ended
print("reset: right code sets the password, clears the lockout, old password and old sessions stop working")

c = V.load(V.CONFIG)
c["ui_allow_from"] = ["10.0.0.0/8"]
V.save(V.CONFIG, c)
s, _, _, _ = req("GET", "/")
assert s == 403
print("address not allowed: 403")

log = V.log_text()
assert "4111111111111111" not in log and "737" not in log and "987654321" not in log and "123456789" not in log and "AB12" not in log and PW not in log and NEW not in log and CODE not in log and '"by": "ui"' in log
print("log: no values, no password")
print("ui ok")
