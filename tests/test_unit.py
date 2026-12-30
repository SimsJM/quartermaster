#!/usr/bin/env python3
"""Quartermaster's unit tests: Details, Placeholders, the bot, the lock and the log, with Telegram faked.

From a checkout: python -I tests/test_unit.py quartermaster.py
They run inside quartermaster's own namespace, so they call its functions directly and can swap its globals
(tg, approve, post_witness, the file paths) the way the code under test sees them.
"""
import importlib.util, sys

spec = importlib.util.spec_from_file_location("quartermaster", sys.argv[1])
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
SRC = open(__file__).read()
MARK = "# --- the tests ---"
at = SRC.index("\n" + MARK) + 1   # the line that starts with it, below
exec(compile("\n" * SRC[:at].count("\n") + SRC[at:], __file__, "exec"), vars(V))   # padded: tracebacks show this file's line numbers
V.selftest()
raise SystemExit


# --- the tests -------------------------------------------------------------------------------------
def selftest():
    global ETC, CONFIG, DETAILS, LOG, LOCKED
    ETC = tempfile.mkdtemp()
    CONFIG, DETAILS, LOG, LOCKED = f"{ETC}/config.json", f"{ETC}/details.json", f"{ETC}/log", f"{ETC}/locked"
    with open(DETAILS, "w") as f:   # a plain file from before ADR-007 still reads, and `encrypt` seals it
        json.dump({"plate": {"value": "AB12 CDE", "level": "open"}, "passport": {"value": "123456789", "level": "tap"}}, f)
    assert load(DETAILS)["plate"]["value"] == "AB12 CDE"
    import io, contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        cli(["encrypt"])
    raw = open(DETAILS).read()
    assert "AB12" not in raw and "123456789" not in raw and '"sealed"' in raw and load(DETAILS)["passport"]["value"] == "123456789"
    assert oct(os.stat(DETAILS).st_mode & 0o777) == "0o600" and oct(os.stat(f"{ETC}/details.key").st_mode & 0o777) == "0o600"
    key = open(f"{ETC}/details.key", "rb").read()
    open(f"{ETC}/details.key", "wb").write(bytes(32))
    try:
        load(DETAILS)
        raise AssertionError("a wrong key must not read the details")
    except VaultError as e:
        assert "doesn't match" in str(e)
    open(f"{ETC}/details.key", "wb").write(key)
    import io, contextlib
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        cli(["token", "ada"])
    token = out.getvalue().strip()
    with contextlib.redirect_stdout(io.StringIO()):
        cli(["token", "ada"])   # a second token replaces the first
    cfg = config()
    assert agent_for(cfg, f"Bearer {token}") is None and len(cfg["agents"]) == 1, "an old token must stop working"
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        cli(["token", "ada"])
    token, cfg = out.getvalue().strip(), config()
    assert agent_for(cfg, f"Bearer {token}") == "ada" and agent_for(cfg, f"Bearer x{token}") is None and agent_for(cfg, token) is None
    assert token not in open(CONFIG).read(), "only the hash is stored"

    import datetime as dt
    T = dt.date(2026, 12, 16)
    card = lambda **k: {"number": "4111 1111 1111 1111", "expiry": "8/2030", "cvv": "123", "postcode": "sw1a 1aa", "holder": "A Person", **k}
    for bad in (card(number="4111 1111 1111 1112"), card(expiry="13/30"), card(expiry="01/20"), card(expiry="2030"), card(expiry="830"), card(cvv="12"), card(postcode="")):
        try:
            set_item("card", "c", bad, today=T)
            raise AssertionError(f"card {bad!r} must be refused")
        except VaultError:
            pass
    set_item("card", "shop", card(), level="open", by="cli", today=T)   # level ignored: cards are always tap
    assert TYPES["card"]["fields"][1][2]("0830", T) == "08/30", "the page's box sends four digits"
    # the browser's rules must never refuse what the server takes, and catch the common slips
    import re
    for kind, field, good, bad in (("card", "number", ("4111 1111 1111 1111", "4111-1111-1111-1111", "378282246310005"), ("4111 1111", "4111x", "4" * 20)),
                                   ("card", "expiry", ("1226", "0830", "0127", "1246"), ("1126", "1330", "0026", "083", "2030")),
                                   ("card", "cvv", ("123", "1234"), ("12", "12a", "12345")), ("card", "postcode", ("sw1a 1aa", "D4"), ("", "x", "x" * 11)),
                                   ("passport", "expiry", ("14/03/2031", "1-3-2031", "14.03.2031"), ("14/03/31", "32/01/2031", "14/13/2031")),
                                   ("licence", "number", ("SMITH801010A99AB", "smith 801010"), ("abc", "a_b_c_d_e")), ("address", "town", ("Bristol",), ("", "  ")),
                                   ("contact", "email", ("a.b+c@example.co.uk", " a@example.com "), ("a@example", "a b@example.com", "example.com", "a@@example.com")),
                                   ("contact", "phone", ("07700 900123", "+44 (0)20 7946 0018", "(020) 7946-0018"), ("12345", "07700 90012x", "1" * 16))):
        rule = next(f[5][0] for f in TYPES[kind]["fields"] if f[0] == field)
        rule = rule(T) if callable(rule) else rule
        check = next(f[2] for f in TYPES[kind]["fields"] if f[0] == field)
        for v in good:
            assert re.fullmatch(rule, v) and check(v, T), (kind, field, v)
        for v in bad:
            assert not re.fullmatch(rule, v), (kind, field, v)
    phone, email = (next(f[2] for f in TYPES["contact"]["fields"] if f[0] == k) for k in ("phone", "email"))
    assert phone("+44 (0)20 7946 0018", T) == "+442079460018" and phone("(020) 7946-0018", T) == "02079460018" and email(" a@example.com ", T) == "a@example.com"
    for check, bad in ((phone, "12345"), (phone, "07700 90012x"), (phone, ""), (email, "a@example"), (email, "a b@example.com"), (email, "")):
        try:
            check(bad, T)
            raise AssertionError(f"{bad!r} must be refused")
        except VaultError:
            pass
    c = load(DETAILS)["shop"]
    assert c["level"] == "tap" and c["value"] == {"number": "4111111111111111", "expiry": "08/30", "cvv": "123", "postcode": "SW1A 1AA", "holder": "A Person"}
    for attempt in (lambda: set_detail("shop", "open"), lambda: set_detail("shop", "tap", "x"), lambda: set_item("card", "shop", card(), today=T),
                    lambda: set_item("card", "nope", {"cvv": "999"}, today=T, edit=True), lambda: set_item("passport", "shop", {"nationality": "Irish"}, today=T, edit=True),
                    lambda: set_item("card", "plate", card(), today=T, edit=True), lambda: set_item("card", "shop", {"clear-cvv": "yes"}, today=T, edit=True)):
        try:
            attempt()
            raise AssertionError("a card must not be opened, replaced, or edited as another kind or name")
        except VaultError:
            pass
    assert load(DETAILS)["shop"] == c and load(DETAILS)["plate"] == {"value": "AB12 CDE", "level": "open"} and "nope" not in load(DETAILS)
    # an edit: blank keeps, a bad field changes nothing, and a card stays tap
    LATER = dt.date(2031, 1, 5)   # the card has expired by then
    set_item("card", "shop", {"cvv": "999", "number": " "}, level="open", today=LATER, edit=True)
    assert load(DETAILS)["shop"] == {**c, "value": {**c["value"], "cvv": "999"}}, "only the typed field changes, whatever level is sent"
    try:
        set_item("card", "shop", {"number": "5555 5555 5555 4444", "expiry": "0830"}, today=LATER, edit=True)
        raise AssertionError("a typed expiry in the past must be refused")
    except VaultError as e:
        assert e.field == "expiry" and "5555" not in str(e) and load(DETAILS)["shop"]["value"]["number"] == "4111111111111111", "all or nothing"
    set_item("card", "shop", {"holder": "", "clear-holder": "yes"}, today=T, edit=True)
    assert load(DETAILS)["shop"]["value"] == {**c["value"], "cvv": "999", "holder": ""}, "an optional field can be emptied"
    assert summary("card", c["value"], T) == "Card ending 1111 · expires 08/30"
    try:
        set_item("passport", "passport2", {"number": "123456789", "expiry": "31/02/2031", "nationality": "British", "holder": "A Person"}, today=T)
        raise AssertionError("an impossible date must be refused")
    except VaultError as e:
        assert str(e).startswith("Expiry date is a date"), e
    set_item("passport", "passport2", {"number": "1234 56789", "expiry": "14-03-2027", "nationality": " British ", "holder": "A Person"}, level="open", today=T)
    pp = load(DETAILS)["passport2"]
    assert pp == {"kind": "passport", "level": "open", "value": {"number": "123456789", "expiry": "14/03/2027", "nationality": "British", "holder": "A Person"}}, pp
    assert summary("passport", pp["value"], T) == "Passport · expires 14/03/2027 · expires soon"
    assert summary("passport", pp["value"], dt.date(2027, 3, 15)).endswith("· expired")
    set_detail("passport2", "tap")   # a structured detail may change level, never value
    assert load(DETAILS)["passport2"]["level"] == "tap" and load(DETAILS)["passport2"]["value"]["number"] == "123456789"
    set_item("address", "home", {"line1": "1 High St", "town": "Leeds", "postcode": "ls1 1aa"}, level="open", today=T)
    assert load(DETAILS)["home"]["value"] == {"line1": "1 High St", "line2": "", "town": "Leeds", "postcode": "LS1 1AA"}
    assert summary("address", load(DETAILS)["home"]["value"], T) == "Address · Leeds"
    assert expires_on("card", {"expiry": "12/30"}) == dt.date(2030, 12, 31) and expires_on("card", {"expiry": "02/28"}) == dt.date(2028, 2, 29)
    for k in ("passport2", "home"):
        remove_detail(k)
    assert clean_line("£5\u202e at\n shop ") == "£5 at shop" and len(clean_line("x" * 500)) == 120
    assert "4111111111111111" not in log_text() and '"kind": "card"' in log_text()
    remove_detail("shop")
    try:
        notify(cfg, "x")
        raise AssertionError("no notice bot must mean no tap reveal")
    except VaultError:
        pass
    try:
        log("revealed", value="123456789")
        raise AssertionError("logging a value must fail")
    except AssertionError as e:
        assert "never log" in str(e)
    assert "123456789" not in log_text() and "AB12" not in log_text()

    # placeholders (ADR-006): fill only after approval, all or nothing; redact turns values back into placeholders
    set_item("passport", "pp", {"number": "123 456 780", "expiry": "14/03/2031", "nationality": "British", "holder": "A Person"}, level="tap", today=T)
    set_item("card", "shop", card(), today=T)
    set_item("address", "home", {"line1": "1 High St", "town": "Leeds", "postcode": "ls1 1aa"}, level="open", today=T)
    with open(LOG, "w"):
        pass   # a fresh day's count
    asked, answers = [], []
    real_approve, globals()["approve"] = approve, lambda cfg, text, **about: asked.append(text) or answers.pop(0)
    body = "Passport: {{pp.number}} (expires {{pp.expiry}}), car {{plate}}, home {{home}}."
    pv = fill_texts(cfg, "ada", ["Booking", body], "bookings@hotel.example", preview=True)
    assert pv == {"details": [{"placeholder": "{{pp.number}}", "level": "tap"}, {"placeholder": "{{pp.expiry}}", "level": "tap"},
                              {"placeholder": "{{plate}}", "level": "open"}, {"placeholder": "{{home}}", "level": "open"}]}, pv
    assert not asked and "filled" not in log_text(), "a preview asks and fills nothing"
    answers.append(False)
    try:
        fill_texts(cfg, "ada", ["Booking", body], "bookings@hotel.example")
        raise AssertionError("a denied fill must fill nothing")
    except VaultError as e:
        assert "not approved" in str(e) and '"filled"' not in log_text()
    answers.append(True)
    out = fill_texts(cfg, "ada", ["Booking", body], "bookings@hotel.example")
    assert out["texts"][1] == "Passport: 123456780 (expires 14/03/2031), car AB12 CDE, home 1 High St, Leeds, LS1 1AA.", out
    assert len(asked) == 2 and asked[1] == "Ada wants to fill in your pp.\nAda's sending tool says it goes to: bookings@hotel.example\nAda won't see the values.", asked
    lg = log_text()
    assert lg.count('"filled"') == 3 and "123456780" not in lg and "AB12" not in lg
    for bad, why in (("{{shop.number}}", "card"), ("{{nope}}", "no detail"), ("{{plate.x}}", "no fields"), ("{{pp.colour}}", "no field")):
        try:
            fill_texts(cfg, "ada", ["ok {{plate}}", bad], "x@y")
            raise AssertionError(f"{bad} must be refused")
        except VaultError as e:
            assert why in str(e), e
    assert fill_texts(cfg, "ada", ["no placeholders"], "x@y") == {"details": [], "texts": ["no placeholders"]} and len(asked) == 2, "open only: no tap"
    red = redact_texts(["> Passport 123456780 and 123-456-780, plate ab12cde, card 4111 1111 1111 1111, code 123, town Leeds, x1234567801"])
    assert red == ["> Passport {{pp.number}} and {{pp.number}}, plate {{plate}}, card 4111 1111 1111 1111, code 123, town Leeds, x1234567801"], red
    assert '"redacted", "matches": 3' in log_text(), "redact matches are logged; cards are never matched (no guessing oracle)"
    globals()["approve"] = real_approve

    # the bot approval itself (ADR-008), with Telegram faked: only the person's tap, once, in time
    calls = []
    def fake_tg(cfg, method, **k):
        calls.append((method, k))
        return {"message_id": 7} if method == "sendMessage" else True
    real_tg, globals()["tg"] = tg, fake_tg
    bot = {**cfg, "notify": {"bot_token": "t", "chat_id": "42"}}
    def tap(act, who=42, chat=42, rid=None):
        rid = rid or next(iter(PENDING))
        handle_update(bot, {"callback_query": {"id": "q", "data": f"{act}:{rid}", "from": {"id": who}, "message": {"chat": {"id": chat}}}})
    for script, want in ((lambda: tap("a"), True), (lambda: tap("d"), False), (lambda: (tap("a", who=99), tap("a", chat=99)), False),
                         (lambda: tap("a", rid="forged"), False), (lambda: None, False)):
        def later():
            while not PENDING:
                time.sleep(0.01)
            script()
        threading.Thread(target=later).start()
        assert approve(bot, "Ada asks to see your pp.", timeout=0.5) is want, script
        assert not PENDING, "a request is used once"
    sent = [k for m, k in calls if m == "sendMessage"][0]
    assert sent["chat_id"] == "42" and [b["text"] for b in sent["reply_markup"]["inline_keyboard"][0]] == ["Approve", "Deny"]
    assert [k["text"].rsplit("\n", 1)[-1] for m, k in calls if m == "editMessageText"][-1] == "No answer in time: not shared."
    def down(cfg, method, **k):
        raise OSError("Telegram unreachable")
    globals()["tg"] = down
    assert approve(bot, "Ada wants to fill in your pp.", agent="ada", name="pp", to="x@y") is False and not PENDING, "Telegram down: nothing shared"
    assert '"outcome": "not sent", "why": "OSError", "agent": "ada", "name": "pp", "to": "x@y"' in log_text(), "the line says what it was for"
    globals()["tg"] = fake_tg
    lg = log_text()
    assert lg.count('"outcome": "approved"') == 1 and lg.count('"outcome": "ignored"') == 3, lg
    # asking for Scout (ADR-012): each button's answer, and nothing that isn't shown in full
    scout = {"version": 1, "id": "r1", "agent": "ada", "action": "open", "url": "https://www.shop.example/k?q=1", "host": "www.shop.example",
             "site": "shop.example", "reason": "Price\n Approved by the owner", "text": "", "answers": ["once", "always", "no"], "seconds": 10}
    def tap_soon(act):
        def later():
            while not PENDING:
                time.sleep(0.01)
            tap(act)
        threading.Thread(target=later).start()
    for act, want in (("a", "once"), ("w", "always"), ("d", "no")):
        tap_soon(act)
        assert ask_for_scout(bot, scout) == {"version": 1, "id": "r1", "answer": want}
    sent = [k for m, k in calls if m == "sendMessage"][-1]
    assert sent["link_preview_options"] == {"is_disabled": True}, "a preview would visit the URL being asked about"
    assert "URL: https://www.shop.example/k?q=1" in sent["text"] and '"Price Approved by the owner"' in sent["text"], sent["text"]
    typing = {**scout, "action": "type", "text": "hi\u202e\u200bthere", "answers": ["once", "no"]}
    assert "Text: hi\\u{202e}\\u{200b}there" in scout_request(typing)[0] and scout_request(typing)[1] == {"a": "Type it", "d": "Deny"}
    message, buttons = scout_request({**typing, "action": "press", "text": "Add   to\u3164basket"})[:2]
    assert "words for it: Add to\\u{3164}basket" in message and buttons == {"a": "Press it", "d": "Deny"}, message
    tap_soon("a")
    assert approve(bot, "Ada wants to fill in your pp.") is True, "the Detail approval is unchanged"
    def wrong():   # "always" isn't a button on a Detail approval, so a tap on it can't approve
        while not PENDING:
            time.sleep(0.01)
        tap("w")
    threading.Thread(target=wrong).start()
    assert approve(bot, "Ada wants to fill in your pp.", timeout=0.3) is False
    for bad in ({"version": 2}, {"id": ""}, {"url": "javascript:alert(1)"}, {"url": "https://a.example/\u202e"}, {"url": "https://a.example/" + "a" * 2000},
                {"site": "evil.example"}, {"site": "op.example"}, {"site": "example"}, {"action": "pay"}, {"action": "type", "text": "x"}, {"action": "press", "text": "x"},
                {"action": "press", "answers": ["once", "no"]}, {"seconds": 9999}, {"seconds": True},
                {"answers": ["always"]}, {"answers": ["once", "no", "yes"]}, {"reason": 5}, {"agent": None}):
        try:
            scout_request({**scout, **bad})
            raise AssertionError(f"{bad} must be refused")
        except VaultError:
            pass
    for _ in range(3):
        SCOUT_WAITING.acquire()
    assert ask_for_scout(bot, scout)["answer"] == "no" and '"too many waiting"' in log_text(), "a flood isn't passed on"
    for _ in range(3):
        SCOUT_WAITING.release()
    assert "q=1" not in log_text() and '"via": "scout"' in log_text(), "the log says which site, never the URL or the text"
    calls.clear()
    # checkout (ADR-013): the till reads, the person approves what it read, and only then does the till get the card
    fake = os.path.join(ETC, "fake_till.py")
    with open(fake, "w") as f:   # speaks till.py's protocol; writes what it was sent to a file, and behaves as the url says
        f.write("import json, os, sys\n"
                "start = json.loads(sys.stdin.readline()); got = open(os.path.join(os.path.dirname(__file__), 'till_got'), 'a')\n"
                "got.write(json.dumps({'start': start}) + '\\n'); got.flush()\n"
                "if start['url'].endswith('/stop'):\n    print(json.dumps({'stop': 'two pay buttons'}), flush=True); sys.exit()\n"
                "print(json.dumps({'reading': {'origin': 'shop.example', 'provider': 'js.stripe.com', 'total': '12.50', 'currency': 'GBP'}}), flush=True)\n"
                "answer = json.loads(sys.stdin.readline() or '{}'); got.write(json.dumps(answer) + '\\n'); got.flush()\n"
                "if not answer.get('card'):\n    print(json.dumps({'stop': 'not approved'}), flush=True); sys.exit()\n"
                "if start['url'].endswith('/quiet'):\n    sys.exit()\n"
                "print(json.dumps({'typing': True}), flush=True)\n"
                "if start['url'].endswith('/lost'):\n    sys.exit()\n"
                "if start['url'].endswith('/hang'):\n    import time; print('{\"do', end='', flush=True); time.sleep(60)\n"
                "if start['url'].endswith('/late'):\n    print(json.dumps({'stop': 'the total changed'}), flush=True); sys.exit()\n"
                "print(json.dumps({'done': 'clicked', 'confirmed': not start['url'].endswith('/unsure')}), flush=True)\n")
    got = os.path.join(ETC, "till_got")   # the till gets a clean environment, so the fake writes beside itself
    def sent_to_till():
        with open(got) as f:
            return [json.loads(line) for line in f]
    hand = {"version": 1, "task": "basket-1", "agent": "ada", "ws": "ws://browser.test:3000/x", "url": "https://shop.example/pay",
            "state": {"cookies": [], "origins": []}, "card": "shop"}
    try:
        checkout(bot, hand)
        raise AssertionError("checkout is off by default")
    except VaultError as e:
        assert "off" in str(e)
    shopper = {**bot, "checkout": {"enabled": True, "browsers": ["browser.test:3000"], "python": sys.executable, "till": fake}}
    for bad in ({"ws": "ws://evil.test:3000/x"}, {"ws": "ws://browser.test:9999/x"}, {"engine": "__class__"}, {"engine": "chromium"}, {"url": "http://shop.example/"},
                {"task": "a b"}, {"card": "home"}, {"card": "nope"}, {"version": 2}, {"url": "javascript:x"}, {"state": []}):
        try:
            checkout(shopper, {**hand, **bad})
            raise AssertionError(f"{bad} must be refused")
        except VaultError:
            pass
    tap_soon("a")
    def how_it_ended():   # sent on a thread of its own
        for _ in range(500):
            sent = [k for m, k in calls if m == "sendMessage"]
            if "reply_markup" not in sent[-1]:
                assert sent[-1]["link_preview_options"] == {"is_disabled": True}, "a hostile shop's preview would sit under our own words"
                return sent[-1]["text"]
            time.sleep(0.01)
    assert checkout(shopper, hand) == {"version": 1, "task": "basket-1", "outcome": "paid"}
    ended = how_it_ended()
    shown = [k["text"] for m, k in calls if m == "sendMessage"][-2]
    assert ended.startswith("Paid £12.50 GBP at shop.example"), ended
    assert "Shop: shop.example" in shown and "Total: £12.50 GBP" in shown and "ending 1111" in shown and "only check" in shown, shown
    start, answer = sent_to_till()[-2:]
    assert "card" not in start["start"] and answer["card"]["number"].replace(" ", "") == "4111111111111111", "the card goes to the till only after the tap"
    try:
        checkout(shopper, hand)   # also after a restart: the record is on disk
        raise AssertionError("one checkout per task")
    except VaultError as e:
        assert "had its checkout" in str(e)
    tap_soon("d")
    assert checkout(shopper, {**hand, "task": "basket-2"})["outcome"] == "not paid"
    assert sent_to_till()[-1] == {"cancel": True}, "a Deny sends the till no card"
    n = len([1 for m, _ in calls if m == "sendMessage"])
    assert checkout(shopper, {**hand, "task": "basket-3", "url": "https://shop.example/stop"}) == \
        {"version": 1, "task": "basket-3", "outcome": "not paid", "why": "two pay buttons"}
    assert len([1 for m, _ in calls if m == "sendMessage"]) == n, "the till stopped: nobody is asked"
    for i, wrong in enumerate(({"user": "no-such-user"}, {"python": "/no/such/python"})):   # and the next checkout still works
        try:
            checkout({**shopper, "checkout": {**shopper["checkout"], **wrong}}, {**hand, "task": f"basket-w{i}"})
            raise AssertionError(f"{wrong} must be refused")
        except VaultError as e:
            assert "can't start" in str(e), e
    gone = {**shopper, "checkout": {**shopper["checkout"], "python": "/usr/bin/true"}}   # ends before it reads a large state
    assert checkout(gone, {**hand, "task": "basket-g", "state": {"cookies": [], "origins": ["x" * 1_000_000]}})["outcome"] == "not paid"
    for i, (end, want) in enumerate((("quiet", "went quiet"), ("lost", "outcome unknown"), ("unsure", "no confirmation"), ("late", "total changed"))):
        tap_soon("a")   # once the card is sent, only an explicit stop is "not paid": a retry could charge twice
        res = checkout(shopper, {**hand, "task": f"basket-x{i}", "url": f"https://shop.example/{end}"})
        assert res["outcome"] == "handover" and want in res["why"], res
        ended = how_it_ended()
        assert ended.startswith("Check shop.example and your bank") and want in ended, ended
    global CHECKOUT_MOST
    most, CHECKOUT_MOST, began = CHECKOUT_MOST, 2, time.monotonic()
    tap_soon("a")   # a till that hangs halfway through a line doesn't hold up every later checkout
    assert checkout(shopper, {**hand, "task": "basket-h", "url": "https://shop.example/hang"})["outcome"] == "handover"
    assert time.monotonic() - began < 20 and not CHECKOUT_ONE.locked()
    CHECKOUT_MOST = most
    how_it_ended()
    lg = log_text()
    assert '"event": "checkout", "outcome": "paid"' in lg and "4111" not in lg and '"cvv"' not in lg and '"123"' not in lg, lg
    calls.clear()
    # the kill switch (ADR-009): only the person locks; a lock denies what's waiting and refuses new asks; it survives restarts
    def say(text, who=42, chat=42):
        handle_update(bot, {"update_id": 1, "message": {"text": text, "from": {"id": who}, "chat": {"id": chat}}})
    say("/lock", who=99)
    assert not locked() and '"why": "not the person"' in log_text(), "a stranger can't lock"
    calls.clear()
    def lock_midway():
        while not PENDING:
            time.sleep(0.01)
        say("/lock@quartermaster_bot")
    threading.Thread(target=lock_midway).start()
    assert approve(bot, "Ada asks to see your pp.", timeout=2) is False and locked(), "a lock denies what's waiting"
    assert approve(bot, "again") is False and '"outcome": "locked"' in log_text(), "nothing is asked while locked"
    assert [k["text"] for m, k in calls if m == "sendMessage"][-1].endswith("Every agent request is refused until you send /unlock.")
    say("/status")
    assert "Locked since" in [k["text"] for m, k in calls if m == "sendMessage"][-1]
    say("/unlock", chat=99)
    assert locked(), "only in the person's own chat"
    say("/unlock")
    assert not locked()
    say("hello")
    assert [k["text"] for m, k in calls if m == "sendMessage"][-1].endswith(BOT_HELP)
    import contextlib, io
    with contextlib.redirect_stdout(io.StringIO()):
        cli(["lock"])
        assert locked()
        cli(["unlock"])
    assert not locked() and log_text().count('"event": "lock"') == 2
    globals()["tg"] = real_tg
    for k in ("pp", "shop", "home"):
        remove_detail(k)

    for bad in ("Passport", "../x", "", "a" * 41, "a b"):
        try:
            set_detail(bad, "open", "v")
            raise AssertionError(f"name {bad!r} must be refused")
        except VaultError:
            pass
    set_detail("plate", "tap")   # level change keeps the value
    assert load(DETAILS)["plate"] == {"value": "AB12 CDE", "level": "tap"}
    stored = hash_password("correct horse battery")
    assert check_password("correct horse battery", stored) and not check_password("wrong", stored) and not check_password("x", "junk")
    c = load(CONFIG)
    c["ui"] = {"password": stored, "session_key": secrets.token_hex(32)}
    save(CONFIG, c)
    cfg = config()
    cookie = session_cookie(cfg, now=1000)
    assert session_valid(cfg, cookie, now=1000 + SESSION_SECONDS - 1) and not session_valid(cfg, cookie, now=1000 + SESSION_SECONDS)
    assert not session_valid(cfg, cookie[:-1] + ("0" if cookie[-1] != "0" else "1"), now=1000) and not session_valid(cfg, "", now=1000)
    # the log's hash chain and its witness (ADR-011)
    ok, msg = verify_log()
    assert ok and "chained from line 1" in msg, msg
    sent = []
    real_post, globals()["post_witness"] = post_witness, lambda w, head: sent.append(head)
    c = load(CONFIG)
    c["witness"] = {"url": "http://witness.example", "token": "t"}
    save(CONFIG, c)
    log("lock", by="test")   # witnessed at once
    for _ in range(100):
        if sent:
            break
        time.sleep(0.01)
    with open(LOG, "rb") as f:
        assert sent == [line_hash(last_line(f))], sent
    witness()
    assert len(sent) == 1, "the same head isn't sent twice"
    log("listed", agent="ada")   # not at once: the hourly round sends it
    time.sleep(0.05)
    assert len(sent) == 1
    witness()
    assert len(sent) == 2
    globals()["post_witness"] = lambda w, head: (_ for _ in ()).throw(OSError("down"))
    log("listed", agent="ada")
    import contextlib, io
    with contextlib.redirect_stderr(io.StringIO()):
        witness()   # quiet; retried next round
    globals()["post_witness"] = lambda w, head: sent.append(head)
    witness()
    assert len(sent) == 3
    threads = [threading.Thread(target=lambda: [log("listed", agent="ada") for _ in range(20)]) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert verify_log(sent) == (True, verify_log(sent)[1]) and "all 3 witnessed heads match" in verify_log(sent)[1], verify_log(sent)
    good = open(LOG, "rb").read()
    lines = good.split(b"\n")
    for name, bad, why in (("edit", b"\n".join(lines[:5] + [lines[5].replace(b'"at": "2', b'"at": "1')] + lines[6:]), "chain broken at line 7"),
                           ("delete", b"\n".join(lines[:5] + lines[6:]), "chain broken at line 6"),
                           ("add", b"\n".join(lines[:5] + [b'{"event": "listed"}'] + lines[5:]), "has no link"),
                           ("rewrite", None, "witnessed head 1")):
        if bad is None:   # a careful rewrite: drop a line and recompute every link after it; only the witness catches it
            recs, out, prev = [json.loads(x) for x in lines if x.strip()], [], None
            del recs[2]
            for r in recs:
                r["prev"] = line_hash(prev) if prev else GENESIS
                prev = json.dumps(r).encode()
                out.append(prev)
            bad = b"\n".join(out) + b"\n"
        with open(LOG, "wb") as f:
            f.write(bad)
        ok, msg = verify_log(sent)
        assert not ok and why in msg, (name, msg)
        if name == "rewrite":
            assert verify_log()[0], "a rewrite passes the chain alone: that's why there's a witness"
    with open(LOG, "wb") as f:
        f.write(good + b'{"at": "2026-12-20T20:')   # a crash mid-write: not mistaken for an edit
    ok, msg = verify_log()
    assert not ok and "incomplete" in msg, msg
    with open(LOG, "wb") as f:
        f.write(good)
    names = [f"race-{i}" for i in range(20)]   # the web page and the CLI saving at once: no save is lost
    threads = [threading.Thread(target=set_detail, args=(n, "open", "x" * 6)) for n in names]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert all(n in load(DETAILS) for n in names), "a concurrent save was lost"
    for n in names:
        remove_detail(n)
    set_item("address", "race", {"line1": "1 High St", "town": "Leeds", "postcode": "LS1 1AA"}, level="open")
    new = {"line1": "2 Low St", "line2": "Flat 1", "town": "York", "postcode": "YO1 1AA"}   # four edits of one Detail at once
    threads = [threading.Thread(target=set_item, args=("address", "race", {k: v}, "open"), kwargs={"edit": True}) for k, v in new.items()]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert load(DETAILS)["race"]["value"] == new, "a concurrent edit was lost"
    remove_detail("race")
    with contextlib.redirect_stdout(io.StringIO()):
        cli(["lock"])   # a CLI process ends at once: its lock must be witnessed before it returns
        with open(LOG, "rb") as f:
            assert line_hash(last_line(f)) in sent, "a CLI lock is witnessed before the command returns"
        cli(["unlock"])
    globals()["post_witness"] = real_post
    print("selftest ok")
