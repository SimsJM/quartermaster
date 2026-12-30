#!/usr/bin/env python3
"""Quartermaster: secrets an agent asks for and never holds (see docs/adr).

  quartermaster.py serve               MCP over HTTPS (streamable HTTP, /mcp) for any agent with a token
  quartermaster.py set NAME open|tap   add or replace a detail; the value is read from stdin, never echoed
  quartermaster.py rm NAME             delete a detail
  quartermaster.py ls                  names and levels, never values
  quartermaster.py token AGENT         mint a token for an agent; prints it once (pipe it straight to the agent)
  quartermaster.py token AGENT fill    mint the agent's fill token: for its sending tools, never its model (ADR-006)
  quartermaster.py token scout ask     mint Scout's token: it can ask the person things on the bot, and nothing else (ADR-012)
  quartermaster.py token scout checkout  mint Scout's checkout token: it can hand a till over, and nothing else (ADR-013)
  quartermaster.py lock | unlock      the kill switch (ADR-009): while locked every agent request is refused; also /lock on the bot
  quartermaster.py verify-log [FILE]  check the log's hash chain, and the witnessed heads in FILE if given (ADR-011)
  quartermaster.py encrypt             encrypt details.json if it is still plain (setup runs it; ADR-007)
  quartermaster.py ui                  the person's write-only web page, with a login (HTTPS, ui_port)
  quartermaster.py password            set the web page password (read from stdin, never echoed); logs out every session
  quartermaster.py ui-cert             make the web page's own certificate (Apple rules: 825 days, server use), if missing or near expiry

Levels: open = returned and logged; tap = never given to an agent (ADR-010): only filled into a message through
its placeholder, after the person taps Approve on a message from Quartermaster's own Telegram bot (ADR-008: only
their Telegram account counts, one use, 2 minutes). Cards are never given to an agent; they are for paying (checkout, later).
Placeholders (ADR-006): an agent writes {{name}} or {{name.field}} and its sending tool asks POST /fill for the
values after the person approves the send, so the model never sees them; POST /redact turns any stored value
in text the agent is about to read back into its placeholder. Both take the agent's fill token, not its MCP token.
Files, all root and 600: /etc/quartermaster/config.json, details.json (AES-GCM, key in details.key: ADR-007);
log /var/log/quartermaster.log (one JSON line per call, never a value).
"""
import contextlib, datetime, fcntl, getpass, hashlib, hmac, html, ipaddress, json, os, pwd, re, secrets, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request

ETC = os.environ.get("QUARTERMASTER_ETC", "/etc/quartermaster")
CONFIG, DETAILS, LOCKED = f"{ETC}/config.json", f"{ETC}/details.json", f"{ETC}/locked"
LOG = os.environ.get("QUARTERMASTER_LOG", "/var/log/quartermaster.log")
DEFAULTS = {"port": 8443, "host": "", "allow_from": [], "agents": {},
            "notify": {"bot_token": "", "chat_id": ""}, "witness": {"url": "", "token": ""}, "cert": f"{ETC}/cert.pem", "key": f"{ETC}/key.pem",
            "ui_port": 8444, "ui_allow_from": [], "ui": {"password": "", "session_key": ""},
            "ui_cert": f"{ETC}/ui-cert.pem", "ui_key": f"{ETC}/ui-key.pem"}
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")   # plate, passport, driving-licence
SESSION_SECONDS, MAX_FAILS = 15 * 60, 5
CODE_SECONDS, CODE_TRIES = 10 * 60, 5


class VaultError(Exception):
    field = ""   # the box on the page that was wrong, when it's known


def load(path, default=None):
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return {} if default is None else default
    return _open_sealed(path, data) if path == DETAILS and "sealed" in data else data


def save(path, data):
    """Atomic write, root only. details.json is always written encrypted."""
    if path == DETAILS:
        data = _seal(path, data)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


# details.json is AES-GCM sealed with a key in its own file (ADR-007). It keeps a copied details.json useless on its own;
# shortcut: the key sits on the same host, so root there can still read both; a key held elsewhere is the upgrade.
AAD = b"quartermaster details v1"


def _key(path, create=False):
    kp = os.path.join(os.path.dirname(path), "details.key")
    if create and not os.path.exists(kp):
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    try:
        with open(kp, "rb") as f:
            key = f.read()
    except FileNotFoundError:
        raise VaultError(f"{kp} is missing, so the details can't be read") from None
    if len(key) != 32:
        raise VaultError(f"{kp} isn't a 32-byte key")
    return key


def _seal(path, data):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import base64
    nonce = secrets.token_bytes(12)
    box = AESGCM(_key(path, create=True)).encrypt(nonce, json.dumps(data).encode(), AAD)
    return {"sealed": 1, "nonce": base64.b64encode(nonce).decode(), "data": base64.b64encode(box).decode()}


def _open_sealed(path, data):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    import base64
    try:
        return json.loads(AESGCM(_key(path)).decrypt(base64.b64decode(data["nonce"]), base64.b64decode(data["data"]), AAD))
    except InvalidTag:
        raise VaultError("details.json doesn't match details.key (wrong key, or the file was changed)") from None


@contextlib.contextmanager
def details_write():
    """One load-change-save of details.json at a time: the web page and the command line both write it."""
    fd = os.open(DETAILS + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def config():
    return {**DEFAULTS, **load(CONFIG)}


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def agent_for(cfg, authorization):
    """The agent a bearer token belongs to, or None."""
    scheme, _, token = (authorization or "").partition(" ")
    return cfg["agents"].get(digest(token)) if scheme.lower() == "bearer" and token else None


# --- the log: one JSON line per event, never a value, hash-chained and witnessed (ADR-011) ----------------
# Each line carries "prev", the SHA-256 of the line before it, so changing or removing a line breaks every link
# after it. The chain alone can be recomputed by whoever edits the file, so the latest hash ("head") is also sent
# to a witness the vault can post to but not delete from (a Gotify app token): at once after approvals and
# locks, otherwise hourly if it changed. verify-log checks the chain and that every witnessed head is still in it.
GENESIS = "0" * 64
WITNESS_NOW = {"approval", "filled", "lock", "unlock"}
WITNESSED = {"head": None}   # last head this process sent


def line_hash(line):
    return hashlib.sha256(line.rstrip(b"\n")).hexdigest()


def last_line(f):
    f.seek(0, 2)
    size = f.tell()
    f.seek(max(0, size - 65536))
    lines = [x for x in f.read().split(b"\n") if x.strip()]
    return lines[-1] if lines else None


def log(event, **fields):
    assert "value" not in fields, "never log a value"
    rec = {"at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "event": event, **fields}
    fd = os.open(LOG, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "rb+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)   # the server and the web page both write: one link at a time
        prev = last_line(f)
        line = json.dumps({**rec, "prev": line_hash(prev) if prev else GENESIS}).encode()
        f.write(line + b"\n")
    if event in WITNESS_NOW:
        threading.Thread(target=witness, args=(line_hash(line),), daemon=True).start()


def log_text():
    """The log without its hash links, for checks that a value never reached it (a link is random hex: "737" can occur)."""
    with open(LOG) as f:
        return re.sub(r', "prev": "[0-9a-f]{64}"', "", f.read())


def post_witness(w, head):
    req = urllib.request.Request(w["url"].rstrip("/") + "/message", json.dumps(
        {"title": "Quartermaster log", "message": head, "priority": 0}).encode(),
        {"Content-Type": "application/json", "X-Gotify-Key": w["token"]})
    with urllib.request.urlopen(req, timeout=10) as r:
        r.read()


def witness(head=None):
    """Send the log's head to the witness, unless this process already sent it. Quiet on failure (it retries hourly);
    a failure isn't logged, since that would move the head."""
    w = config().get("witness") or {}
    if not (w.get("url") and w.get("token")):
        return
    if head is None:
        try:
            with open(LOG, "rb") as f:
                last = last_line(f)
        except FileNotFoundError:
            return
        head = line_hash(last) if last else None
    if not head or head == WITNESSED["head"]:
        return
    try:
        post_witness(w, head)
        WITNESSED["head"] = head
    except Exception as e:
        print(f"quartermaster: witness not reached: {type(e).__name__}", file=sys.stderr)


def witness_hourly():
    while True:
        witness()
        time.sleep(3600)


def verify_log(witnessed=()):
    """(ok, message). The chain must hold from its first link on, and each witnessed head must be a line's hash. A head
    commits to every line before it, so the newest witnessed head alone covers the whole log up to that point."""
    try:
        with open(LOG, "rb") as f:
            lines = [x for x in f.read().split(b"\n") if x.strip()]
    except FileNotFoundError:
        lines = []
    hashes, prev, first = [], None, None
    for i, line in enumerate(lines, 1):
        try:
            rec = json.loads(line)
        except ValueError:
            if i == len(lines) and not line.rstrip().endswith(b"}"):
                return False, f"line {i}, the last, is incomplete: a crash or a full disk while writing it, not an edit"
            return False, f"line {i} isn't a log line: it was changed"
        if "prev" in rec:
            first = first or i
            if rec["prev"] != (line_hash(prev) if prev else GENESIS):
                return False, f"chain broken at line {i}: line {i - 1} was changed, or lines were removed or added there"
        elif first:
            return False, f"line {i} has no link: it was added by hand"
        hashes.append(line_hash(line))
        prev = line
    known = set(hashes)
    for n, head in enumerate(witnessed, 1):
        if head not in known:
            return False, f"witnessed head {n} ({head[:12]}…) is not in the log: lines up to it were changed or removed"
    return True, (f"OK: {len(lines)} lines" + (f", chained from line {first}" if first else "")
                  + (f"; the witnessed head matches" if len(witnessed) == 1 else f"; all {len(witnessed)} witnessed heads match" if witnessed
                     else "; no witnessed heads given"))


def clean_line(text, most=120):
    """Agent-supplied text shown in an approval and the log (the recipients of a fill): no control or direction
    characters, and cut to `most`."""
    text = "".join(c for c in (text or "") if c.isprintable() and not ("\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069"))
    return " ".join(text.split())[:most]


# --- placeholders (ADR-006) ----------------------------------------------------------------------------
PLACEHOLDER = re.compile(r"\{\{\s*([a-z0-9][a-z0-9-]{0,39})(?:\.([a-z0-9_]+))?\s*\}\}")


def _placeholder_value(d, name, field):
    """The text a placeholder stands for, or VaultError. Cards never go into text: they are for paying."""
    entry = d.get(name)
    if entry is None:
        raise VaultError(f"no detail called {name!r}; list_details shows the names")
    if entry.get("kind") == "card":
        raise VaultError(f"{name} is a card; cards are never written into a message")
    v = entry["value"]
    if not entry.get("kind"):
        if field:
            raise VaultError(f"{name} has no fields; write {{{{{name}}}}}")
        return v
    if field is None:
        return ", ".join(x for x in v.values() if x)
    if field not in v:
        raise VaultError(f"{name} has no field {field!r}; it has {', '.join(v)}")
    return v[field]


def fill_texts(cfg, agent, texts, to, preview=False):
    """Check (preview) or fill every placeholder in texts. All or nothing: any bad placeholder refuses the lot.
    A real fill is called by the agent's sending tool only after the person approved the message, which names `to`."""
    d = load(DETAILS)
    found = {}   # (name, field) -> level, in first-seen order
    for t in texts:
        for m in PLACEHOLDER.finditer(t):
            _placeholder_value(d, m[1], m[2])
            found[(m[1], m[2])] = d[m[1]]["level"]
    tap = sorted({n for (n, _), lv in found.items() if lv == "tap"})
    details = [{"placeholder": "{{" + n + ("." + f if f else "") + "}}", "level": lv} for (n, f), lv in found.items()]
    if preview or not found:
        return {"details": details, **({} if preview else {"texts": texts})}
    where = clean_line(to)
    who = agent.title()   # `to` is the sending tool's own claim: Quartermaster can't see where the text really goes
    if tap and not approve(cfg, f"{who} wants to fill in your {', '.join(tap)}.\n{who}'s sending tool says it goes to: {where}\n"
                                f"{who} won't see the values.", agent=agent, name=",".join(tap), to=where):
        log("declined", agent=agent, name=",".join(tap), to=where)
        raise VaultError("not approved on Quartermaster's bot (denied, no answer, or the bot couldn't reach the person), so nothing was filled")
    for n in dict.fromkeys(n for n, _ in found):
        log("filled", agent=agent, name=n, level=d[n]["level"], to=where)
    return {"details": details, "texts": [PLACEHOLDER.sub(lambda m: _placeholder_value(d, m[1], m[2]), t) for t in texts]}


def _secret_patterns(d):
    """(regex, placeholder) for every stored value an agent shouldn't read back: plain details whole, and the secret
    fields of structured ones. Spaces, dashes and case are ignored, so 'ab12cde' matches 'AB12 CDE'."""
    out = []
    for name, e in d.items():
        if e.get("kind") == "card":
            continue   # cards never go into text; redacting them would let a fill token confirm guessed numbers
        if e.get("kind"):
            secret = {k for k, _, _, hidden, *_ in TYPES[e["kind"]]["fields"] if hidden}
            pairs = [(e["value"][k], "{{" + name + "." + k + "}}") for k in secret if e["value"].get(k)]
        else:
            pairs = [(e["value"], "{{" + name + "}}")]
        for value, ph in pairs:
            core = re.sub(r"[\s-]", "", value)
            if len(core) >= 5:   # shortcut: shorter values (a 3-digit security code) would hit ordinary text; cards never go out anyway
                out.append((re.compile(r"(?<![A-Za-z0-9])" + r"[\s-]?".join(map(re.escape, core)) + r"(?![A-Za-z0-9])", re.I), ph, core))
    return sorted(out, key=lambda x: -len(x[2]))


def redact_texts(texts):
    """Every stored value in texts turned back into its placeholder, so a sent copy or a quoted reply can't hand it to the agent.
    shortcut: plain and spaced forms only, not base64 or URL-encoded copies; add those if a sending tool starts emitting them."""
    pats, hits = _secret_patterns(load(DETAILS)), 0
    for rx, ph, _ in pats:
        for i, t in enumerate(texts):
            texts[i], n = rx.subn(ph, t)
            hits += n
    if hits:
        log("redacted", matches=hits)   # many calls with matches = someone testing guesses
    return texts


def luhn(number):
    digits = [int(c) for c in reversed(number)]
    return sum(d if i % 2 == 0 else (d * 2 - 9 if d > 4 else d * 2) for i, d in enumerate(digits)) % 10 == 0


def _text(most, least=1):
    def check(v, today):
        v = " ".join((v or "").split())
        if not least <= len(v) <= most:
            raise VaultError("is needed" if not v else f"is too long (at most {most})")
        return v
    return check


def _optional(check):
    return lambda v, today: check(v, today) if (v or "").strip() else ""


def _card_number(v, today):
    v = "".join(c for c in v or "" if c.isdigit())
    if not (12 <= len(v) <= 19 and luhn(v)):
        raise VaultError("isn't valid; check the digits")
    return v


def _month_year(v, today):
    v = re.sub(r"^\s*(\d\d)(\d\d)\s*$", r"\1/\2", v or "")   # the page's box takes four digits and draws the slash
    m = re.fullmatch(r"\s*(\d{1,2})\s*/\s*(\d{2}|\d{4})\s*", v)
    if not m or not 1 <= int(m[1]) <= 12:
        raise VaultError("is month/year, e.g. 08/28")
    month, year = int(m[1]), int(m[2][-2:]) + 2000
    if (year, month) < (today.year, today.month):
        raise VaultError("has passed: that card has expired")
    return f"{month:02d}/{year % 100:02d}"


def _date(v, today):
    try:
        return datetime.datetime.strptime(" ".join((v or "").split()).replace("-", "/").replace(".", "/"), "%d/%m/%Y").strftime("%d/%m/%Y")
    except ValueError:
        raise VaultError("is a date: day/month/year, e.g. 14/03/2031")


def _code(least, most, what):
    def check(v, today):
        v = "".join((v or "").upper().split())
        if not re.fullmatch(f"[A-Z0-9]{{{least},{most}}}", v):
            raise VaultError(f"is {what}")
        return v
    return check


def _postcode(v, today):
    v = " ".join((v or "").upper().split())
    if not 2 <= len(v) <= 10:
        raise VaultError("is needed")
    return v


def _email(v, today):
    v = (v or "").strip()
    if len(v) > 100 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s.]+", v):
        raise VaultError("isn't an email address, such as alex@example.com")
    return v


def _phone(v, today):
    v = re.sub(r"^(\+\d+)\(0\)", r"\1", re.sub(r"[\s.-]", "", v or ""))   # +44 (0)20 is +44 20
    v = re.sub(r"[()]", "", v)
    if not re.fullmatch(r"\+?[0-9]{7,15}", v):
        raise VaultError("is 7 to 15 digits, with or without a + first")
    return v


def _months_left(today):
    """The browser's rule for the expiry box: four digits, from this month to 20 years on."""
    y = today.year % 100
    return (f"({'|'.join(f'{m:02d}' for m in range(today.month, 13))}){y:02d}"
            f"|(0[1-9]|1[0-2])({'|'.join(f'{(y + n) % 100:02d}' for n in range(1, 21))})")


# What the browser checks while you type: (pattern, what to say). The checks above decide; these only help, and can't do a card's check digit.
# Browsers want "-" and "/" escaped inside [ ].
ANY = (r".*\S.*", "This is needed")
PRINTED = (r"\s*([A-Za-z0-9]\s*){5,20}", "5 to 20 letters and digits, as printed")
DAY = (r"\s*(0?[1-9]|[12][0-9]|3[01])[\/.\-](0?[1-9]|1[0-2])[\/.\-][0-9]{4}\s*", "Day/month/year, such as 14/03/2031")
POSTCODE = (r"\s*\S.{0,8}\S\s*", "2 to 10 characters")


def expires_on(kind, value):
    """The last valid day of a card, passport or licence, or None."""
    e = value.get("expiry")
    if not e:
        return None
    if kind == "card":
        m, y = (int(x) for x in e.split("/"))
        return datetime.date(2000 + y + (m == 12), m % 12 + 1, 1) - datetime.timedelta(days=1)
    return datetime.datetime.strptime(e, "%d/%m/%Y").date()


# Each kind of detail: its fields (key, label, check, secret?, greyed-out example, browser's rule), what the list may show, and whether it is always tap.
# A new kind is one entry here; the page, the checks and the agents' view follow from it.
TYPES = {
    "card": {"label": "Card", "tap_only": True, "example": "shopping-card",
             "hint": "Used only at checkout, when it's on: put into the payment provider's box after you tap Pay. Cards are always Tap and are never given to an agent.",
             "fields": [("number", "Card number", _card_number, True, "1234 5678 9012 3456", (r"[ \-]*([0-9][ \-]*){12,19}", "12 to 19 digits")), ("expiry", "Expiry (MM/YY)", _month_year, False, "MMYY", (_months_left, "Month then year, not in the past, such as 0830")),
                        ("cvv", "Security code", _code(3, 4, "the 3 or 4 digits on the back"), True, "123", (r"[0-9]{3,4}", "3 or 4 digits")),
                        ("postcode", "Billing postcode", _postcode, False, "SW1A 1AA", POSTCODE), ("holder", "Name on card (optional)", _optional(_text(60)), False, "Alex Smith", (r".{0,60}", "60 characters at most"))],
             "show": lambda v: f"Card ending {v['number'][-4:]} · expires {v['expiry']}"},
    "address": {"label": "Address", "example": "home-address",
                "fields": [("line1", "Address line 1", _text(80), False, "12 High Street", ANY), ("line2", "Address line 2 (optional)", _optional(_text(80)), False, "Flat 3", (r".{0,80}", "80 characters at most")),
                           ("town", "Town or city", _text(60), False, "Bristol", ANY), ("postcode", "Postcode", _postcode, False, "SW1A 1AA", POSTCODE)],
                "show": lambda v: f"Address · {v['town']}"},
    "contact": {"label": "Contact", "example": "contact",
                "hint": "Your own name, email and phone, for shops and forms.",
                "fields": [("full_name", "Full name", _text(80), False, "Alex Smith", ANY),
                           ("email", "Email", _email, False, "alex@example.com", (r"\s*[^@\s]+@[^@\s]+\.[^@\s.]+\s*", "An email address, such as alex@example.com")),
                           ("phone", "Phone", _phone, False, "07700 900123", (r"\s*\+?[ .\(\)\-]*([0-9][ .\(\)\-]*){7,15}", "7 to 15 digits, with or without a + first"))],
                "show": lambda v: f"Contact · {v['full_name']}"},
    "passport": {"label": "Passport", "example": "passport",
                 "fields": [("number", "Passport number", _code(5, 20, "letters and digits, as printed"), True, "510234567", PRINTED),
                            ("expiry", "Expiry date (DD/MM/YYYY)", _date, False, "DD/MM/YYYY", DAY), ("nationality", "Nationality", _text(40), False, "British", ANY),
                            ("holder", "Name as printed", _text(80), False, "Alex Smith", ANY)],
                 "show": lambda v: f"Passport · expires {v['expiry']}"},
    "licence": {"label": "Driving licence", "example": "driving-licence",
                "fields": [("number", "Licence number", _code(5, 20, "letters and digits, as printed"), True, "SMITH801010A99AB", PRINTED),
                           ("expiry", "Expiry date (DD/MM/YYYY)", _date, False, "DD/MM/YYYY", DAY)],
                "show": lambda v: f"Driving licence · expires {v['expiry']}"},
}


def summary(kind, value, today=None):
    """What the page and `ls` may show for a structured detail: never a secret field."""
    text, end = TYPES[kind]["show"](value), expires_on(kind, value)
    today = today or datetime.date.today()
    if end and end < today:
        text += " · expired"
    elif end and (end - today).days <= 90:
        text += " · expires soon"
    return text


def set_item(kind, name, fields, level="tap", by="ui", today=None, edit=False):
    """Add a structured detail (card, passport, licence, address), or edit a saved one. Values checked, never echoed.
    An edit keeps, unchecked, each field that comes in blank; a "clear-<field>" empties an optional one."""
    if kind not in TYPES:
        raise VaultError(f"unknown kind {kind!r}")
    t = TYPES[kind]
    if not NAME.match(name or ""):
        raise VaultError(f"names are lower case letters, digits and dashes, up to 40 (e.g. {t['example']})")
    level = "tap" if t.get("tap_only") else level
    if level not in ("open", "tap"):
        raise VaultError("level is open or tap")
    today = today or datetime.date.today()
    value = {}
    with details_write():
        d = load(DETAILS)
        if edit and d.get(name, {}).get("kind") != kind:   # the page was open while it was deleted or replaced
            raise VaultError(f"there's no {t['label'].lower()} called {name} any more, so nothing was saved")
        if not edit and name in d:
            raise VaultError(f"{name} already exists. Change it in its row")
        for key, label, check, *_ in t["fields"]:
            if edit and not fields.get(key, "").strip() and not fields.get(f"clear-{key}"):
                value[key] = d[name]["value"].get(key, "")
                continue
            try:
                value[key] = check(fields.get(key, ""), today)
            except VaultError as e:
                wrong = VaultError(f"{label.split(' (')[0]} {e}")
                wrong.field = key
                raise wrong
        d[name] = {"kind": kind, "level": level, "value": value}
        save(DETAILS, d)
    log("set", name=name, level=level, kind=kind, by=by)


def notify(cfg, text):
    """One-way notice to the person through Quartermaster's own bot. Raises if it can't be sent."""
    tg(cfg, "sendMessage", chat_id=cfg["notify"]["chat_id"], text=text, link_preview_options={"is_disabled": True})


# --- approval through Quartermaster's own bot (ADR-008) ----------------------------------------------
# The agent's chat can't approve anything: only a tap on this bot's message, from the person's own Telegram
# account (chat_id), on a request id made here (random, one use, APPROVE_SECONDS) counts.
APPROVE_SECONDS = 120
PENDING = {}   # request id -> {"done": Event, "act": the button tapped, "buttons": letter -> label}; this process only


def tg(cfg, method, **params):
    """One Telegram Bot API call with Quartermaster's own bot; its result, or VaultError."""
    n = cfg["notify"]
    if not (n.get("bot_token") and n.get("chat_id")):
        raise VaultError("tap details are off until a notice bot is set in config.json")
    req = urllib.request.Request(f"https://api.telegram.org/bot{n['bot_token']}/{method}", json.dumps(params).encode(),
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=params.get("timeout", 0) + 15) as r:
        out = json.load(r)
    if out.get("ok") is not True:
        raise VaultError(f"Telegram refused {method}")
    return out["result"]


YES_NO = {"a": "Approve", "d": "Deny"}


def approve(cfg, text, timeout=APPROVE_SECONDS, **about):
    """Ask the person on the bot; True only if they tap Approve in time."""
    return ask_person(cfg, text, YES_NO, timeout, "not shared", **about) == "a"


def ask_person(cfg, text, buttons, timeout, otherwise, **about):
    """Ask the person on the bot; the letter of the button they tap in time, or "d". Blocks this thread, never the
    server. `about` (agent, name, to) goes on the log line, so each approval says what it was for."""
    if locked():
        log("approval", outcome="locked", **about)
        return "d"
    rid = secrets.token_urlsafe(16)
    PENDING[rid] = {"done": threading.Event(), "act": "d", "buttons": buttons}
    try:
        try:
            msg = tg(cfg, "sendMessage", chat_id=cfg["notify"]["chat_id"], text=text, link_preview_options={"is_disabled": True},
                     reply_markup={"inline_keyboard": [[{"text": label, "callback_data": f"{act}:{rid}"} for act, label in buttons.items()]]})
        except Exception as e:   # Telegram down, no bot, a timeout: nobody was asked, so nothing is shared
            log("approval", outcome="not sent", why=type(e).__name__, **about)
            return "d"
        answered = PENDING[rid]["done"].wait(timeout)
        act = PENDING[rid]["act"] if answered and not locked() else "d"
    finally:
        PENDING.pop(rid, None)
    try:
        tg(cfg, "editMessageText", chat_id=cfg["notify"]["chat_id"], message_id=msg["message_id"], link_preview_options={"is_disabled": True},
           text=f"{text}\n\n" + (f"{'Approved' if act == 'a' else buttons[act]} {datetime.datetime.now(datetime.timezone.utc):%H:%M} UTC." if act != "d"
                                 else "Denied." if answered else f"No answer in time: {otherwise}."))
    except Exception:
        pass   # the decision stands even if the message can't be updated
    log("approval", outcome="approved" if act != "d" else "denied" if answered else "expired", **about,
        **({"answer": buttons[act]} if len(buttons) > 2 and act != "d" else {}))
    return act


# --- asking for Scout (ADR-012) --------------------------------------------------------------------
# Scout, a browsing server, sends its approvals here so the person has one bot. Its token only asks: it can't
# reach the tools, a Detail or a fill. The person's answer goes back to Scout and releases nothing here.
SCOUT_BUTTONS = {"once": ("a", "Open once"), "always": ("w", "Always allow this site"), "no": ("d", "Deny")}
SCOUT_WAITING = threading.BoundedSemaphore(3)   # shortcut: shared by every Agent, make it per Agent if they crowd each other out


def scout_request(req):
    """Scout's approver spec, version 1: the message for the person, the buttons and the log fields, or VaultError."""
    def text(name, most, least=0):
        v = req.get(name)
        if not isinstance(v, str) or not least <= len(v) <= most:
            raise VaultError(f"{name} is missing or too long")
        return v
    def visible(t):   # a hidden character must not hide what is being approved
        blank = "\u115f\u1160\u2800\u3164\uffa0"   # they count as printable
        return "".join(c if c.isprintable() and c not in blank else f"\\u{{{ord(c):x}}}" for c in t)
    if not isinstance(req, dict) or req.get("version") != 1:
        raise VaultError("only version 1 is supported")
    text("id", 100, 1)
    agent, action, url, typed = clean_line(text("agent", 40, 1)), req.get("action"), text("url", 2000, 1), text("text", 500)
    reason, seconds, answers = clean_line(text("reason", 1000), 300) or "nothing", req.get("seconds"), req.get("answers")
    try:
        host = urllib.parse.urlsplit(url).hostname
    except ValueError:
        host = None
    if not host or not url.startswith(("http://", "https://")) or not url.isascii() or not url.isprintable() or " " in url:
        raise VaultError("url isn't a web address")
    if type(seconds) is not int or not 10 <= seconds <= 600:
        raise VaultError("seconds must be 10 to 600")
    if not isinstance(answers, list) or not {"once", "no"} <= set(map(str, answers)) <= set(SCOUT_BUTTONS):
        raise VaultError("answers must be once, no and maybe always")
    buttons = dict(SCOUT_BUTTONS[a] for a in SCOUT_BUTTONS if a in answers)
    if action == "open":
        lines = [f"{agent} wants to open a page it wasn't shown.", f"Site: {host}", f"URL: {url}"]
        if "always" in answers:
            site = text("site", 253, 1)
            if host != site and not host.endswith(f".{site}"):
                raise VaultError("site doesn't match url")
            if "." not in site.strip("."):   # "uk" or "com" would allow a whole top-level domain with one tap
                raise VaultError("site must be a site, not a top-level domain")
            lines.append(f"Always allowing {site} means it may be sent anything {agent} knows.")
    elif action == "type" and typed and "always" not in answers:
        buttons["a"] = "Type it"
        lines = [f"{agent} wants to type on a page. The site can read it at once.", f"Site: {host}", f"Page: {url}", f"Text: {visible(typed)}"]
    elif action == "press" and typed and "always" not in answers:
        buttons["a"] = "Press it"
        lines = [f"{agent} wants to press something that may submit or confirm. It can't be undone from here.", f"Site: {host}", f"Page: {url}",
                 f"The page's words for it: {' '.join(visible(typed).split())}"]
    else:
        raise VaultError("action must be open, or type or press with text and no always")
    lines += [f'{agent} says (its own words, not checked): "{reason}"', f"No answer in {seconds} seconds counts as no."]
    message = "\n\n".join(lines)
    if len(message) > 4000:   # Telegram's limit is 4096, and the outcome is added later
        raise VaultError("too long to show in full")
    return message, buttons, seconds, {"agent": agent, "action": action, "to": host}


def ask_for_scout(cfg, req):
    """The person's answer in the approver spec's form. Anything but a tap in time is a no."""
    message, buttons, seconds, about = scout_request(req)
    act = "d"
    if SCOUT_WAITING.acquire(blocking=False):
        try:
            act = ask_person(cfg, message, buttons, seconds, "Scout was told no", via="scout", **about)
        finally:
            SCOUT_WAITING.release()
    else:
        log("approval", outcome="not sent", why="too many waiting", via="scout", **about)
    return {"version": 1, "id": req["id"], "answer": next(a for a, (letter, _) in SCOUT_BUTTONS.items() if letter == act)}


# --- checkout (ADR-013) ----------------------------------------------------------------------------
# Scout stops at the till and hands its browser session over. The till (till.py, its own process) opens its own
# context in that browser, reads the shop, provider, total and currency, and waits. The person approves what the till
# read, never what Scout said; only then does the till get the card, over a pipe, to type into a listed provider's
# frame and press Pay once. Off until checkout.enabled is set in config.json.
CHECKOUT = {"enabled": False, "browsers": [], "python": "", "till": "", "user": "", "ca": "", "allow_http": False,
            "providers": ["js.stripe.com", "adyen.com", "braintreegateway.com", "checkout.com", "worldpay.com",
                          "opayo.co.uk", "sagepay.com", "barclaycard.co.uk"]}
CHECKOUT_ONE = threading.Lock()   # one checkout at a time
CHECKOUT_MOST = 390   # seconds a till may live: longer than its waits add up to, shorter than Scout waits
SYMBOL = {"GBP": "£", "EUR": "€"}


def checkouts():
    """Tasks that have had their checkout: one per task, ever, across restarts."""
    with contextlib.suppress(FileNotFoundError), open(f"{ETC}/checkouts") as f:
        return set(f.read().split())
    return set()


def checkout_request(cfg, req):
    """Scout's hand-over, checked: (settings, task, agent, card name, card) or VaultError. Nothing here is believed
    about the page: the till reads it."""
    c = {**CHECKOUT, **cfg.get("checkout", {})}
    if not c["enabled"]:
        raise VaultError("checkout is off (checkout.enabled in config.json)")
    if not isinstance(req, dict) or req.get("version") != 1:
        raise VaultError("only version 1 is supported")
    task, agent, ws, url, name = (req.get(k) for k in ("task", "agent", "ws", "url", "card"))
    if not all(isinstance(v, str) and 0 < len(v) <= 2000 for v in (task, agent, ws, url, name)):
        raise VaultError("task, agent, ws, url and card are needed")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", task):
        raise VaultError("task is letters, digits, dots, dashes and underscores")
    if task in checkouts():
        raise VaultError("this task has had its checkout; a second one needs a new task")
    parts = urllib.parse.urlsplit(ws)
    if parts.scheme not in ("ws", "wss") or parts.netloc not in c["browsers"]:   # host:port, set by the owner
        raise VaultError("ws isn't one of the browsers in checkout.browsers")
    if req.get("engine", "firefox") != "firefox":   # in Chrome, a page's scripts can see what the till sets
        raise VaultError("engine must be firefox (Camoufox)")
    if not (url.startswith("https://") or c["allow_http"] and url.startswith("http://")):
        raise VaultError("url isn't an https address")
    if not isinstance(req.get("state"), dict) or not isinstance(req["state"].get("cookies", []), list):
        raise VaultError("state must be the browser's storage state")
    entry = load(DETAILS).get(name)
    if not entry or entry.get("kind") != "card":
        raise VaultError(f"{name!r} isn't a card; list_details shows the cards")
    return c, task, clean_line(agent, 40), name, entry["value"]


def till_line(till, seconds):
    import select
    if not select.select([till.stdout], [], [], seconds)[0]:
        return {"lost": "the till didn't answer in time"}
    try:
        line = till.stdout.readline()
        said = json.loads(line) if line else {"lost": "the till stopped"}
        return said if isinstance(said, dict) else {"lost": "the till said something else"}
    except ValueError:
        return {"lost": "the till said something that isn't JSON"}


def checkout(cfg, req):
    """The whole checkout for one task. Returns Scout's answer; never a card value."""
    c, task, agent, name, card = checkout_request(cfg, req)
    out = {"version": 1, "task": task}
    if not CHECKOUT_ONE.acquire(blocking=False):
        log("checkout", outcome="busy", agent=agent)
        return {**out, "outcome": "not paid", "why": "another checkout is running"}
    till = watchdog = None
    try:
        with open(f"{ETC}/checkouts", "a") as f:
            f.write(task + "\n")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": tempfile.gettempdir()}   # no DEBUG=pw:* from ours
        if c["ca"]:   # the browser's own certificate, for wss://
            env["NODE_EXTRA_CA_CERTS"] = c["ca"]
        try:
            # Without extra_groups the till would keep root's groups.
            who = {"user": c["user"], "group": pwd.getpwnam(c["user"]).pw_gid, "extra_groups": []} if c["user"] else {}
            till = subprocess.Popen([c["python"] or sys.executable, "-I", c["till"] or os.path.join(os.path.dirname(os.path.abspath(__file__)), "till.py")],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=env, cwd="/", **who)
        except (KeyError, OSError) as e:
            raise VaultError(f"the till can't start ({type(e).__name__}): check checkout in config.json") from None
        watchdog = threading.Timer(CHECKOUT_MOST, till.kill)   # a till that hangs mid-line ends too: read as "lost"
        watchdog.daemon = True
        watchdog.start()
        def tell(msg):
            with contextlib.suppress(OSError):   # a till that has gone shows as "lost" when it's read
                till.stdin.write(json.dumps(msg) + "\n")
                till.stdin.flush()
        # The waits add up to less than the 420 seconds Scout waits: 100, the person's 120, 30, 90, and 10 to close.
        tell({"ws": req["ws"], "engine": req.get("engine", "firefox"), "state": req["state"], "url": req["url"],
              "providers": c["providers"], "allow_http": c["allow_http"]})
        first = till_line(till, 100)
        r = first.get("reading")
        if not r:
            why = clean_line(first.get("stop") or first.get("lost") or "the till stopped before reading the page", 200)
            log("checkout", outcome="not paid", agent=agent, why=why)
            return {**out, "outcome": "not paid", "why": why}   # nobody was asked, and the till never had the card
        shop, total = clean_line(r["origin"], 100), f"{SYMBOL.get(r['currency'], '')}{clean_line(r['total'], 20)} {clean_line(r['currency'], 30)}"
        about = {"agent": agent, "to": shop, "name": name}
        act = ask_person(cfg, f"{agent.title()} wants to pay.\n\nShop: {shop}\nPayment by: {clean_line(r['provider'], 60)}\n"
                              f"Total: {total}, as the page shows it\nCard: {name}, ending {card['number'][-4:]}\n\n"
                              "Your bank may not ask you to confirm. If it doesn't, this tap is the only check.",
                         {"a": "Pay", "d": "Deny"}, APPROVE_SECONDS, "not paid", via="checkout", **about)
        if act != "a" or locked():
            tell({"cancel": True})
            log("checkout", outcome="not paid", why="not approved", total=total, **about)
            return {**out, "outcome": "not paid", "why": "not approved"}
        tell({"card": {k: card.get(k, "") for k in ("number", "expiry", "cvv", "postcode")}})
        del card
        # Only an explicit stop before "typing" means nothing was paid. Anything else may have paid: never say
        # "not paid" then, or a retry could charge twice.
        res = till_line(till, 30)
        if res.get("typing"):
            res = till_line(till, 90)
            outcome, why = ("paid", "") if res.get("confirmed") else \
                ("handover", res.get("why") or res.get("stop") or
                 ("clicked Pay, no confirmation seen" if res.get("done") else "the card was typed, outcome unknown"))
        elif "stop" in res:
            outcome, why = "not paid", res["stop"]
        else:
            outcome, why = "handover", "the till went quiet with the card: check the shop before anything else"
        why = clean_line(why, 200)
        log("checkout", outcome=outcome, total=total, **about, **({"why": why} if why else {}))
        ended = f"Paid {total} at {shop}. Look for the shop's confirmation email." if outcome == "paid" else \
            f"Not paid at {shop}: {why}. Nothing was charged." if outcome == "not paid" else \
            f"Check {shop} and your bank: {total} may have been paid. What happened: {why}."
        def tell_person():   # they tapped Pay; a slow Telegram mustn't hold up the answer
            with contextlib.suppress(Exception):
                notify(cfg, ended)
        threading.Thread(target=tell_person, daemon=True).start()
        return {**out, "outcome": outcome, **({"why": why} if why else {})}
    finally:
        try:
            if till:
                with contextlib.suppress(Exception):
                    till.stdin.close()
                try:
                    till.wait(timeout=10)   # let it close its context
                except subprocess.TimeoutExpired:
                    till.kill()
                    till.wait()
            if watchdog:
                watchdog.cancel()
        finally:
            CHECKOUT_ONE.release()


# --- the kill switch (ADR-009) ---------------------------------------------------------------------
# A file, so a lock survives a restart. While it exists, every agent request (MCP, /fill, /redact) is refused
# and nothing waits for approval. Only the person (on the bot) or root (on the command line) can lock or unlock.
LOCKED_MSG = "Quartermaster is locked by its owner; nothing is shared until they unlock it"


def locked():
    return os.path.exists(LOCKED)


def set_lock(on, by):
    if on:
        with open(LOCKED, "w") as f:
            f.write(datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
        for p in list(PENDING.values()):   # anything waiting for a tap is denied
            p["done"].set()
    elif locked():
        os.remove(LOCKED)
    log("lock" if on else "unlock", by=by)


BOT_HELP = "Send /lock to stop every agent getting anything from Quartermaster, /unlock to allow it again, /status to check."


def handle_command(cfg, msg):
    """A message to the bot. Only the person's own, in their chat with the bot; anyone else gets no answer."""
    me = str(cfg["notify"]["chat_id"])
    if not (str(msg.get("from", {}).get("id")) == me and str(msg.get("chat", {}).get("id")) == me):
        log("command", outcome="ignored", why="not the person")
        return
    cmd = (msg.get("text") or "").strip().split("@")[0].split(" ")[0].lower()
    if cmd == "/lock":
        set_lock(True, "bot")
        text = "Locked. Every agent request is refused until you send /unlock."
    elif cmd == "/unlock":
        set_lock(False, "bot")
        text = "Unlocked. Agents can ask again; Tap details still need your Approve."
    elif cmd == "/status":
        text = f"Locked since {open(LOCKED).read()[:16].replace('T', ' ')} UTC." if locked() else "Open: agents can ask."
    else:
        text = BOT_HELP
    try:
        tg(cfg, "sendMessage", chat_id=me, text=text)
    except Exception:
        pass   # the lock holds whether or not the reply goes out


def handle_update(cfg, update):
    """A button tap, or a message (handle_command). A tap counts only from the person's own account, in their chat
    with the bot, for a live request."""
    if update.get("message"):
        return handle_command(cfg, update["message"])
    cq = update.get("callback_query")
    if not cq:
        return
    me = str(cfg["notify"]["chat_id"])
    act, _, rid = (cq.get("data") or "").partition(":")
    p = PENDING.get(rid)
    mine = str(cq.get("from", {}).get("id")) == me and str(cq.get("message", {}).get("chat", {}).get("id")) == me
    if mine and p and act in p["buttons"] and not p["done"].is_set() and not locked():
        p["act"] = act
        p["done"].set()
        note = "Denied" if act == "d" else "Approved"
    else:
        note = "Not yours, or no longer waiting"
        log("approval", outcome="ignored", why="not the person" if not mine else "unknown or used request")
    try:
        tg(cfg, "answerCallbackQuery", callback_query_id=cq["id"], text=note)
    except Exception:
        pass


def poll_approvals():
    """Long-poll the bot for button taps (outbound only: no port opens). Runs in serve() as a daemon thread."""
    offset, menu = None, False
    while True:
        try:
            cfg = config()
            if not menu:   # the bot's / menu, so /lock is one tap away
                menu = tg(cfg, "setMyCommands", commands=[{"command": "lock", "description": "Stop every agent"},
                                                          {"command": "unlock", "description": "Allow agents again"},
                                                          {"command": "status", "description": "Locked or open?"}])
            for u in tg(cfg, "getUpdates", timeout=50, allowed_updates=["callback_query", "message"], **({"offset": offset} if offset else {})):
                offset = u["update_id"] + 1
                handle_update(cfg, u)
        except Exception:
            time.sleep(5)


# --- MCP server ------------------------------------------------------------------------------------
def serve():
    import uvicorn
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.transport_security import TransportSecuritySettings

    cfg = config()
    srv = MCPServer("quartermaster", instructions="Details the person keeps out of your memory. To put one in an email, don't fetch it: "
                    "write its placeholder ({{name}} or {{name.field}}) in the draft and it is filled in after the person approves, "
                    "without you seeing it. Tap details are only ever used that way. get_detail gives open details only; "
                    "never save a value to memory or skills.")

    def caller(ctx):
        """The calling agent. While locked every tool refuses; the connection stays up so clients don't give up on
        Quartermaster and come back by themselves after /unlock (ADR-009)."""
        agent = agent_for(config(), ctx.request_context.request.headers.get("authorization"))
        if locked():
            log("refused", agent=agent, why="locked")
            raise VaultError(LOCKED_MSG)
        return agent

    @srv.tool(description="Names, levels and placeholders of the details. Never values. Open: get_detail gives it. Tap and cards: never given to you; "
              "write the placeholder where it's needed and it is filled in after the person approves.")
    def list_details(ctx: Context) -> list:
        log("listed", agent=caller(ctx))
        return [{"name": k, "level": v["level"], **({"kind": v["kind"]} if v.get("kind") else {}),
                 "placeholders": [] if v.get("kind") == "card" else ["{{" + k + "." + f + "}}" for f in v["value"]] if v.get("kind") else ["{{" + k + "}}"]}
                for k, v in sorted(load(DETAILS).items())]

    @srv.tool(description="Get an open detail's value into this conversation. Tap details and cards are never given out (ADR-010): "
              "to use one, write its placeholder ({{name}} or {{name.field}}, list_details shows them) where it is needed, and it is "
              "filled in after the person approves, without you seeing it. Use the value for the task at hand only; never save it.")
    def get_detail(name: str, ctx: Context) -> dict:
        agent = caller(ctx)
        entry = load(DETAILS).get(name)
        if entry is None:
            raise VaultError(f"no detail called {name!r}; list_details shows the names")
        if entry.get("kind") == "card" or entry["level"] == "tap":   # never into a chat: placeholders only (ADR-010)
            log("refused", agent=agent, name=name, why="placeholder only")
            what = "a card" if entry.get("kind") == "card" else "a tap detail"
            raise VaultError(f"{name} is {what}, so it is never given to an agent. Write its placeholder where it's needed "
                             f"(list_details shows it) and it is filled in after the person approves, without you seeing it"
                             + (". Cards are only used at checkout" if entry.get("kind") == "card" else ""))
        log("revealed", agent=agent, name=name, level=entry["level"])
        return {"name": name, "value": entry["value"], **({"kind": entry["kind"]} if entry.get("kind") else {})}

    app = srv.streamable_http_app(stateless_http=True, transport_security=TransportSecuritySettings(
        enable_dns_rebinding_protection=True, allowed_hosts=[f"{cfg['host']}:{cfg['port']}"]))

    async def reply(send, status, body):
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"application/json" if status != 403 else b"text/plain")]})
        await send({"type": "http.response.body", "body": body if isinstance(body, bytes) else json.dumps(body).encode()})

    async def placeholders(scope, receive, send, agent):
        """POST /fill {texts, to, preview} and /redact {texts}: for the agent's sending tools, never its model (ADR-006).
        POST /ask: for Scout (ADR-012)."""
        body = b""
        while True:
            m = await receive()
            body += m.get("body", b"")
            if len(body) > (5_000_000 if scope["path"] == "/checkout" else 200_000):   # a shop's stored state can be large
                return await reply(send, 413, {"error": "too large"})
            if not m.get("more_body"):
                break
        try:
            req = json.loads(body or b"{}")
            import anyio   # fill and ask may wait for the person's tap: off the event loop
            if scope["path"] == "/ask":
                if scope["method"] != "POST":
                    raise VaultError("POST a JSON object")
                return await reply(send, 200, await anyio.to_thread.run_sync(lambda: ask_for_scout(config(), req)))
            if scope["path"] == "/checkout":
                if scope["method"] != "POST":
                    raise VaultError("POST a JSON object")
                return await reply(send, 200, await anyio.to_thread.run_sync(lambda: checkout(config(), req)))
            texts = req.get("texts")
            if scope["method"] != "POST" or not isinstance(texts, list) or not all(isinstance(t, str) for t in texts):
                raise VaultError("POST a JSON object with texts: a list of strings")
            if scope["path"] == "/redact":
                return await reply(send, 200, {"texts": redact_texts(texts)})
            if not str(req.get("to", "")).strip():
                raise VaultError("say where the message goes in to")
            out = await anyio.to_thread.run_sync(lambda: fill_texts(config(), agent, texts, str(req["to"]), preview=bool(req.get("preview"))))
            return await reply(send, 200, out)
        except (VaultError, ValueError) as e:
            return await reply(send, 400, {"error": str(e)})

    async def guard(scope, receive, send):
        """Only listed addresses with a known token get past this; everything else is a logged 403.
        MCP takes the agent's token, /fill and /redact its separate fill token, /ask and /checkout Scout's own two: none
        works for another."""
        if scope["type"] == "http":
            cfg = config()   # read per request: a new or revoked token takes effect without a restart
            ip = (scope.get("client") or ("", 0))[0]
            auth = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
            kind = {"/fill": "fillers", "/redact": "fillers", "/ask": "askers", "/checkout": "checkers"}.get(scope["path"], "agents")
            filler = kind != "agents"
            agent = agent_for({"agents": cfg.get(kind, {})}, auth)
            if ip not in cfg["allow_from"] or agent is None:
                log("refused", ip=ip, why="address" if ip not in cfg["allow_from"] else "token")
                return await reply(send, 403, b"forbidden")
            if locked() and filler:   # MCP stays connected while locked; its tools refuse (caller)
                log("refused", ip=ip, agent=agent, why="locked")
                return await reply(send, 423, {"error": LOCKED_MSG})
            if filler:
                return await placeholders(scope, receive, send, agent)
        await app(scope, receive, send)

    threading.Thread(target=poll_approvals, daemon=True).start()
    threading.Thread(target=witness_hourly, daemon=True).start()
    uvicorn.run(guard, host="0.0.0.0", port=cfg["port"], ssl_certfile=cfg["cert"], ssl_keyfile=cfg["key"], log_level="warning")


# --- writes, shared by the command line and the web page -----------------------------------------
def set_detail(name, level, value=None, by="cli"):
    """Add or replace a detail; value None keeps the current value (a level change)."""
    if not NAME.match(name or ""):
        raise VaultError("names are lower case letters, digits and dashes, up to 40 (e.g. driving-licence)")
    if level not in ("open", "tap"):
        raise VaultError("level is open or tap")
    with details_write():
        d = load(DETAILS)
        kind = d.get(name, {}).get("kind")
        if kind == "card" and level != "tap":
            raise VaultError("cards are always tap")
        if kind and value is not None:
            raise VaultError(f"a {TYPES[kind]['label'].lower()} can't be changed here. Change it in its row on the web page")
        if kind:   # structured: only the level changes
            d[name]["level"] = level
            save(DETAILS, d)
        else:
            if value is None:
                if name not in d:
                    raise VaultError(f"no detail called {name!r}")
                value = d[name]["value"]
            if not value.strip():
                raise VaultError("empty value; nothing saved")
            d[name] = {"value": value.strip(), "level": level}
            save(DETAILS, d)
    log("set", name=name, level=level, **({"kind": kind} if kind else {}), by=by)


def remove_detail(name, by="cli"):
    with details_write():
        d = load(DETAILS)
        if d.pop(name, None) is None:
            raise VaultError(f"no detail called {name!r}")
        save(DETAILS, d)
    log("removed", name=name, by=by)


def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return f"scrypt${salt.hex()}${h.hex()}"


def check_password(pw, stored):
    try:
        _, salt, _ = stored.split("$")
        return hmac.compare_digest(hash_password(pw, bytes.fromhex(salt)), stored)
    except ValueError:
        return False


def session_cookie(cfg, now=None):
    exp = str(int((now or time.time()) + SESSION_SECONDS))
    return exp + "." + hmac.new(bytes.fromhex(cfg["ui"]["session_key"]), exp.encode(), "sha256").hexdigest()


def session_valid(cfg, cookie, now=None):
    exp, _, mac = (cookie or "").partition(".")
    key = cfg["ui"].get("session_key")
    if not (key and exp.isdigit() and int(exp) > (now or time.time())):
        return False
    return hmac.compare_digest(mac, hmac.new(bytes.fromhex(key), exp.encode(), "sha256").hexdigest())


def set_password(pw, by="cli"):
    if len(pw) < 12:
        raise VaultError("use at least 12 characters")
    c = load(CONFIG)
    c["ui"] = {"password": hash_password(pw), "session_key": secrets.token_hex(32)}   # new key: every session ends
    save(CONFIG, c)
    log("ui_password", by=by)


def ui_cert():
    """The page's own certificate, which devices trust. Separate from the agents' one (they pin that).
    It can only vouch for this vault's address (name constraint), so a stolen key can't impersonate other sites."""
    cfg = config()
    crt, key, host = cfg["ui_cert"], cfg["ui_key"], cfg["host"]
    if os.path.exists(crt) and subprocess.run(["openssl", "x509", "-checkend", str(30 * 86400), "-noout", "-in", crt],
                                                            capture_output=True).returncode == 0:
        return False
    try:
        ipaddress.ip_address(host)
        san, allowed = f"IP:{host}", f"IP:{host}/255.255.255.255"
    except ValueError:
        san = allowed = f"DNS:{host}"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "825",
                    "-subj", f"/CN=Quartermaster {host}", "-addext", f"subjectAltName={san}",
                    "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0", "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
                    "-addext", "extendedKeyUsage=serverAuth", "-addext", f"nameConstraints=critical,permitted;{allowed}",
                    "-keyout", key, "-out", crt], check=True, capture_output=True)
    os.chmod(key, 0o600)
    log("ui_cert", host=host)
    return True


# --- web page --------------------------------------------------------------------------------------
STYLE = ('*{box-sizing:border-box}'
         "body{margin:0;background:var(--bg);color:var(--ink);font:var(--fs)/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;-webkit-font-smoothing:antialiased}"
         '.bar{position:sticky;top:0;z-index:1;display:flex;justify-content:space-between;align-items:center;padding:.6rem max(1rem,calc(50% - var(--w)/2));background:var(--barbg);border-bottom:1px solid var(--line);-webkit-backdrop-filter:saturate(1.8) blur(16px);backdrop-filter:saturate(1.8) blur(16px)}'
         '.brand{display:flex;align-items:center;gap:.5rem;font-weight:650;letter-spacing:-.01em}'
         '.brand svg{color:var(--acc)}main{max-width:var(--w);margin:0 auto;padding:2.25rem 1rem 5rem}'
         'h1{font-size:var(--h1);line-height:1.1;letter-spacing:-.025em;font-weight:700;margin:0 0 .6rem}'
         'h2{font-size:1.15em;letter-spacing:-.01em;margin:2.75rem 0 .75rem}p{margin:0}'
         '.lead{color:var(--mute);max-width:34rem}'
         '.pill{font-size:.78em;font-weight:600;padding:.15rem .55rem;border-radius:99px;background:var(--fill);color:var(--mute)}'
         '.pill.tap{background:var(--accsoft);color:var(--acctext)}'
         '.list{list-style:none;margin:0;padding:0;background:var(--card);border-radius:var(--r);box-shadow:var(--shadow);overflow:hidden}'
         '.list li+li{border-top:1px solid var(--line)}'
         'summary{display:flex;align-items:center;gap:.8rem;padding:.75rem 1rem;min-height:56px;cursor:pointer;list-style:none}'
         'summary::-webkit-details-marker{display:none}summary:hover{background:var(--hover)}'
         '.ic{display:grid;place-items:center;width:32px;height:32px;border-radius:9px;background:var(--fill);color:var(--mute);flex:none}'
         '.ic.tap{background:var(--accsoft);color:var(--acctext)}.tt{flex:1;min-width:0;display:grid}'
         '.tt b,.tt small{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.msg,.err{overflow-wrap:anywhere}'
         ".tt small{color:var(--mute);font:.8em/1.3 ui-monospace,'SF Mono',Menlo,monospace}"
         '.chev{color:var(--mute);transition:transform .2s}details[open] .chev{transform:rotate(90deg)}'
         '.body{padding:.25rem 1rem 1.1rem 3.8rem}label{display:block;font-weight:550;font-size:.92em;margin:0 0 .35rem}'
         '.hint{color:var(--mute);font-size:.85em;margin:-.6rem 0 1rem}.body>.hint{margin-top:0}'
         'input:not([type=hidden],[type=checkbox],[type=radio]){font:inherit;font-size:16px;width:100%;min-height:44px;padding:.55rem .8rem;margin:0 0 1rem;border:1px solid var(--line2);border-radius:var(--ri);background:var(--field);color:var(--ink);transition:border-color .15s,box-shadow .15s}'
         'input::placeholder{color:var(--mute)}.why,.lead,.hint{text-wrap:pretty}'
         'input:not([type=hidden],[type=checkbox],[type=radio]):focus{outline:0;border-color:var(--acc);box-shadow:0 0 0 3px var(--ring)}'
         'fieldset.lvl{border:0;padding:0;margin:0 0 1.1rem}'
         'legend{font-weight:550;font-size:.92em;padding:0;margin:0 0 .35rem}'
         '.seg{display:grid;grid-auto-flow:column;grid-auto-columns:1fr;padding:3px;border-radius:calc(var(--ri) + 2px);background:var(--fill)}'
         '.seg label{position:relative;margin:0;text-align:center;padding:.5rem;min-height:38px;border-radius:var(--ri);cursor:pointer;color:var(--mute);font-weight:600;transition:background .15s,color .15s}'
         '.seg input{position:absolute;inset:0;opacity:0;margin:0;cursor:pointer}'
         '.seg label:has(:checked){background:var(--raised);color:var(--ink);box-shadow:0 1px 2px rgba(0,0,0,.14),0 0 0 .5px rgba(0,0,0,.05)}'
         '.seg label:has(:focus-visible){outline:2px solid var(--acc);outline-offset:1px}'
         '.why{color:var(--mute);font-size:.85em;margin:.45rem 0 0}.why span{display:none}'
         '.lvl:has([value=open]:checked) .o,.lvl:has([value=tap]:checked) .t{display:inline}'
         'button{font:inherit;font-weight:600;min-height:44px;padding:.55rem 1.1rem;border-radius:var(--ri);border:1px solid var(--line2);background:var(--raised);color:var(--ink);cursor:pointer;transition:background .15s,filter .15s}'
         'button.go{background:var(--acc);border-color:transparent;color:var(--on);box-shadow:var(--btnshadow)}'
         'button.go:hover{filter:brightness(1.08)}'
         'button.ghost{border:0;background:none;color:var(--mute);min-height:36px;padding:.4rem .6rem}'
         'button.ghost:hover{color:var(--ink)}.add button.go,.solo button.go{width:100%}'
         '.del{display:flex;justify-content:space-between;align-items:center;margin-top:1rem;padding-top:1rem;border-top:1px solid var(--line)}'
         '.sure{display:flex;gap:.6rem;align-items:center;margin:0;font-weight:500;color:var(--mute)}'
         '.del button{color:var(--mute);background:none;border-color:transparent}.sure input{width:18px;height:18px;margin:0;accent-color:var(--danger)}'
         '.del:has(:checked) button{background:var(--danger);border-color:transparent;color:#fff}'
         '.card{background:var(--card);border-radius:var(--r);box-shadow:var(--shadow);padding:1.25rem}'
         '.msg,.err{display:flex;gap:.6rem;align-items:center;border-radius:var(--ri);padding:.7rem .95rem;margin:0 0 1.5rem;font-weight:550;font-size:.95em}'
         '.msg{background:var(--okbg);color:var(--ok)}.err{background:var(--badbg);color:var(--bad)}'
         ".msg::before,.err::before{content:'';flex:none;width:8px;height:8px;border-radius:50%;background:currentColor}"
         '.empty{background:var(--card);border-radius:var(--r);box-shadow:var(--shadow);padding:2rem 1.25rem;text-align:center;color:var(--mute)}'
         '.solo{max-width:23rem;padding-top:16vh;text-align:center}.solo .card{text-align:left;margin-top:1.5rem}'
         '.solo .msg,.solo .err{margin:1.25rem 0 0;text-align:left}'
         '.brand.big{display:inline-grid;place-items:center;width:56px;height:56px;border-radius:16px;background:var(--card);box-shadow:var(--shadow);margin:0 0 1.25rem}'
         '.brand.big svg{width:28px;height:28px}'
         '.solo p>a{display:inline-block;margin-top:1.5rem;padding:.6rem 1.4rem;border-radius:var(--ri);background:var(--acc);color:var(--on);font-weight:600;text-decoration:none}'
         ':focus-visible{outline:2px solid var(--acc);outline-offset:2px}::selection{background:var(--ring)}'
         '@media(max-width:480px){.body{padding-left:1rem}}.muted{color:var(--mute);font-size:.9em}'
         '.solo form{text-align:left;margin-top:1.5rem}'
         '.solo form:not(.out) button{width:100%;background:var(--acc);color:var(--on);border-color:transparent}'
         '.out,.solo .out{text-align:center}.solo .lead{margin:.25rem auto 0}.code{font-family:ui-monospace,monospace;letter-spacing:.35em}'
         '.hid:not(:placeholder-shown){-webkit-text-security:disc}.sec:has(:checked) .hid{-webkit-text-security:none}'
         '.sec,.exp{position:relative}.show{position:absolute;top:0;right:0;display:flex;gap:.35rem;align-items:center;margin:0;color:var(--mute);cursor:pointer}'
         '.show input{width:16px;height:16px;margin:0;accent-color:var(--acc)}'
         '.exp input:not([type=hidden],[type=checkbox],[type=radio]),.exp::after{font:16px/24px ui-monospace,Menlo,monospace}.exp input{letter-spacing:1ch}'
         ".exp::after{content:'/';position:absolute;top:10px;left:calc(.8rem + 1px + 3ch);pointer-events:none}.exp:has(:placeholder-shown)::after{color:var(--mute)}"
         '.keep:has(:placeholder-shown)::after{content:none}.keep input::placeholder{letter-spacing:0;font-family:system-ui,sans-serif}'
         ':is(.add,.body) input[pattern]{margin:0}.rule{display:block;visibility:hidden;color:var(--mute);font-size:.82em;line-height:1.3rem;margin:.1rem 0 .55rem}'
         'input:invalid:not(:placeholder-shown)+.rule{visibility:visible}input:user-invalid+.rule{visibility:visible;color:var(--bad)}'
         ':is(.add,.body) input:not([type=hidden],[type=checkbox],[type=radio]):user-invalid{border-color:var(--bad)}'
         '.solo .back a{display:inline;margin:1rem 0 0;padding:0;background:none;color:var(--mute);font-weight:500}'
         '.out button,.bar button{border:0;background:none;color:var(--mute);min-height:36px;padding:.4rem .6rem}'
         '.out button:hover,.bar button:hover{color:var(--ink)}.bar nav{display:flex;gap:.25rem}.bar button{white-space:nowrap}@media(max-width:370px){.bar{padding:.6rem .5rem}.bar .brand{font-size:.9em;gap:.3rem}.bar nav{gap:0}.bar button{padding:.4rem .3rem;font-size:.85em}}'
         ':root{color-scheme:light dark;--fs:15px;--w:38rem;--h1:1.75rem;--r:12px;--ri:8px;--bg:#fbfbfa;--card:#fff;--raised:#fff;--field:#fff;--ink:#18181b;--mute:#6b6b70;--line:#ececea;--line2:#e2e2df;--fill:#f2f2f0;--fill2:#d9d9d6;--hover:#fafaf9;--acc:#17603d;--on:#fff;--accsoft:#e6f2eb;--acctext:#145535;--ring:rgba(23,96,61,.2);--danger:#dc2626;--barbg:rgba(251,251,250,.8);--shadow:0 0 0 1px var(--line2),0 1px 2px rgba(0,0,0,.04);--btnshadow:inset 0 1px 0 rgba(255,255,255,.2),0 1px 2px rgba(0,0,0,.2);--okbg:#ebf7ee;--ok:#18663a;--badbg:#fdecea;--bad:#b42318}'
         'h1{font-weight:640;letter-spacing:-.03em}.list summary{min-height:50px}'
         '@media(prefers-color-scheme:dark){:root{--bg:#09090b;--card:#111113;--raised:#2c2c32;--field:#0c0c0e;--ink:#ededef;--mute:#8b8b93;--line:#1f1f23;--line2:#2a2a30;--fill:#18181c;--fill2:#33333a;--hover:#151518;--acc:#2b7a52;--on:#fff;--accsoft:#13251b;--acctext:#86d3a8;--ring:rgba(61,154,106,.3);--danger:#e5484d;--barbg:rgba(9,9,11,.7);--shadow:0 0 0 1px var(--line2),inset 0 1px 0 rgba(255,255,255,.04);--okbg:#0f2417;--ok:#6fd394;--badbg:#2a1012;--bad:#ff8e8e}'
         'body{background:radial-gradient(40rem 16rem at 50% -8rem,rgba(43,122,82,.22),transparent 70%) no-repeat,var(--bg)}}'
         '.kinds{display:flex;flex-wrap:wrap;gap:.5rem;margin:0 0 1rem}'
         '.kinds label{position:relative;flex:1 0 30%;display:grid;place-items:center;min-height:44px;margin:0;padding:.4rem;border:1px solid var(--line2);border-radius:var(--ri);background:var(--raised);color:var(--mute);font-weight:600;cursor:pointer}'
         '.kinds input{position:absolute;inset:0;opacity:0;margin:0;cursor:pointer}.kinds label:hover{color:var(--ink)}'
         '.kinds label:has(:checked){background:var(--accsoft);border-color:var(--acc);color:var(--acctext)}'
         '.kinds label:has(:focus-visible){outline:2px solid var(--acc);outline-offset:1px}'
         '@supports selector(:has(a)){' + "".join(f".adder:not(:has(#k-{k}:checked))>.f-{k}{{display:none}}" for k in ("text", *TYPES)) + '}')

ICONS = {   # inline SVG only (CSP allows no image files)
    'brand': "<svg width=22 height=22 viewBox='0 0 32 32' aria-hidden=true fill=none stroke=currentColor stroke-width=4.5 stroke-linecap=round stroke-linejoin=round><mask id=qk maskUnits=userSpaceOnUse x=0 y=0 width=32 height=32><rect width=32 height=32 fill=#fff /><path d='M16 21l4.5 4.5l9-9' stroke=#000 stroke-width=10 /></mask><circle cx=14 cy=14 r=10 stroke-width=4.5 mask=url(#qk) /><path d='M16 21l4.5 4.5l9-9'/></svg>",   # the Q-tick: logo.svg, logo-mark.svg
    'open': "<svg width=20 height=20 viewBox='0 0 24 24' aria-hidden=true fill=none stroke=currentColor stroke-width=1.7 stroke-linecap=round stroke-linejoin=round><rect x=4 y=10 width=16 height=11 rx=3 /><path d='M8 10V7a4 4 0 0 1 7.7-1.5'/></svg>",
    'tap': "<svg width=20 height=20 viewBox='0 0 24 24' aria-hidden=true fill=none stroke=currentColor stroke-width=1.7 stroke-linecap=round stroke-linejoin=round><rect x=4 y=10 width=16 height=11 rx=3 /><path d='M8 10V7a4 4 0 0 1 8 0v3'/></svg>",
    'chev': "<svg class=chev width=16 height=16 viewBox='0 0 24 24' aria-hidden=true fill=none stroke=currentColor stroke-width=2 stroke-linecap=round stroke-linejoin=round><path d='m9 6 6 6-6 6'/></svg>",
}
# the Q-tick (logo-mark.svg) as the tab icon: quoted XML, unlike ICONS. Needs img-src data: in the CSP
FAVICON = "data:image/svg+xml," + urllib.parse.quote('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><style>svg{color:#17603d}@media(prefers-color-scheme:dark){svg{color:#86d3a8}}</style><mask id="qk" maskUnits="userSpaceOnUse" x="0" y="0" width="32" height="32"><rect width="32" height="32" fill="#fff"/><path d="M16 21l4.5 4.5l9-9" stroke="#000" stroke-width="10" stroke-linecap="round" stroke-linejoin="round" fill="none"/></mask><circle cx="14" cy="14" r="10" fill="none" stroke="currentColor" stroke-width="4.5" mask="url(#qk)"/><path d="M16 21l4.5 4.5l9-9" fill="none" stroke="currentColor" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/></svg>')


def page(title, body, status=200, cookie=None):
    from starlette.responses import HTMLResponse
    if not body.startswith("<header"):   # the small one-card pages: sign in, new password, signed out, forbidden
        body = f"<main class=solo><span class='brand big'>{ICONS['brand']}</span>{body}</main>"
    r = HTMLResponse(f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><link rel=icon href=\"{FAVICON}\">"
                     f"<title>{title}</title><style>{STYLE}</style></head><body>{body}</body></html>", status)
    r.headers.update({"Cache-Control": "no-store", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin",   # not no-referrer: browsers then send Origin: null on POST, failing the same-site check
                     
                      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'"})
    return with_session(r, cookie) if cookie is not None else r


def with_session(response, cookie):
    """Set (or, with "", clear) the session cookie: HTTPS only, hidden from scripts, never sent from other sites."""
    response.set_cookie("av_session", cookie, max_age=SESSION_SECONDS if cookie else 0, secure=True, httponly=True, samesite="strict")
    return response


def login_page(note="", status=200):
    return page("Quartermaster: sign in", f"<h1>Quartermaster</h1>{note}<form class=card method=post action=/login>"
                "<label for=pw>Password</label><input id=pw name=password type=password autocomplete=current-password required autofocus>"
                "<button>Sign in</button></form>"
                "<form method=post action=/forgot class=out><button>Forgot password?</button></form>", status)


def reset_page(note="", status=200):
    return page("Quartermaster: new password", f"<h1>Set a new password</h1>{note}"
                "<p class=lead>We sent a 6-digit code to your Telegram. It works for 10 minutes.</p><form class=card method=post action=/reset>"
                "<label for=c>Code</label><input id=c name=code inputmode=numeric autocomplete=one-time-code required pattern='[0-9]{6}' maxlength=6 autofocus class=code>"
                "<label for=p1>New password</label><input id=p1 name=password type=password autocomplete=new-password required minlength=12>"
                "<p class=hint>12 characters or more.</p>"
                "<label for=p2>Type it again</label><input id=p2 name=again type=password autocomplete=new-password required minlength=12>"
                "<button>Set password</button></form>"
                "<p class=back><a href=/>Back</a></p>", status)


def details_page(note="", opened="", name="", kind="card", failed="", wrong=""):
    """Create, update and delete. Read stops at names and levels: values are never sent back to the browser.
    opened: the row to show open (the one just changed). name: refills Add's name after an error (never the value).
    failed: the error from Add, or from the opened row; wrong: the field it's about, if known (else Add's name box)."""
    say = {"open": "An agent gets it at once.", "tap": "An agent never sees it. It's filled into a message only after you tap Approve on Quartermaster's Telegram bot."}

    details = load(DETAILS)
    bad = f"e-{opened}-{wrong}" if opened else "n" if kind not in TYPES else f"{kind}-{wrong or 'n'}"

    def level(chosen, form=""):   # a segmented control of two radios; CSS shows the chosen one's meaning
        fa = f" form={form}" if form else ""
        segs = "".join(f"<label><input type=radio name=level value={lv}{fa}{' checked' if lv == chosen else ''}>{lv.capitalize()}</label>" for lv in ("open", "tap"))
        return (f"<fieldset class=lvl><legend>Level</legend><div class=seg>{segs}</div>"
                f"<p class=why><span class=o>{say['open']}</span><span class=t>{say['tap']}</span></p></fieldset>")

    def item_row(k, v):   # a structured detail: only its summary is shown, and a blank box keeps what's saved
        n, kind, lv, f = html.escape(k, quote=True), v["kind"], v["level"], f"u-{k}"
        tap_only = TYPES[kind].get("tap_only")
        return (f"<li><details name=rows{' open' if k == opened else ''}><summary><span class='ic {lv}'>{ICONS[lv]}</span>"
                f"<span class=tt><b>{n.replace('-', ' ').capitalize()}</b><small>{html.escape(summary(kind, v['value']))}</small></span>"
                f"<span class='pill {lv}'>{lv.capitalize()}</span>{ICONS['chev']}</summary>"
                f"<div class=body>{'<p class=hint>Always Tap.</p>' if tap_only else ''}"
                f"<form id={f} method=post action=/update><input type=hidden name=name value='{n}'><input type=hidden name=kind value={kind}>"
                f"{boxes(kind, f'e-{n}', keep=True)}{'' if tap_only else level(lv, f)}<button class=go>Save</button></form>"
                f"<form class=del method=post action=/delete><input type=hidden name=name value='{n}'>"
                f"<label class=sure><input type=checkbox name=confirm value=yes required> I'm sure</label><button>Delete</button></form></div></details></li>")

    def box(id, name, label, example, rule=None, secret=False, more="", kind="", keep=False):
        """One labelled input. With a rule, what's wrong shows under it as you type (CSS only, no script).
        keep: it edits a saved field, so blank is fine and keeps it."""
        pattern, says = rule or ("", "")
        if callable(pattern):
            pattern = pattern(datetime.date.today())
        if keep and rule is ANY:
            says = "Type it, or leave it blank to keep it"
        if rule:
            more += f" pattern='{pattern}' title='{says}' aria-describedby={id}-r"
        more += "" if "(optional)" in label or not rule or keep else " required"
        above = ""
        if failed and id == bad:   # the error sits right above the wrong box, so both are on the screen
            above, more = failed, more + " autofocus"
        keys = {"card-number": "numeric", "card-cvv": "numeric", "contact-email": "email", "contact-phone": "tel"}.get(f"{kind}-{name}")   # a phone's keyboard
        more += f" inputmode={keys}" if keys else " autocapitalize=characters" if name == "postcode" else ""
        fill = {"address-line1": "address-line1", "address-line2": "address-line2", "address-town": "address-level2",
                "address-postcode": "postal-code"}.get(f"{kind}-{name}", "off")   # the browser may fill in an address, and nothing else
        slash, example = example == "MMYY", "Leave blank to keep it" if keep else example
        says = f"<small class=rule id={id}-r>{says}</small>" if rule else ""
        if secret:   # type=text, hidden by CSS: a password box can't be shown without a script. No spellcheck: some browsers send that text away
            return (f"{above}<div class=sec><label for={id}>{label}</label><input id={id} name={name} class=hid autocomplete=off autocapitalize=off autocorrect=off "
                    f"spellcheck=false placeholder='{example}'{more}>{says}"
                    f"<label class=show><input type=checkbox autocomplete=off aria-label='Show {label.lower()}'>Show</label></div>")
        field = f"<input id={id} name={name} autocomplete={fill} placeholder='{example}'{more}>{says}"
        if slash:   # four digits; the slash is drawn by CSS
            field = f"<div class='exp{' keep' if keep else ''}'>{field.replace('<input', '<input inputmode=numeric maxlength=4')}</div>"
        if keep and "(optional)" in label:
            return (f"{above}<div class=sec><label for={id}>{label}</label>{field}<label class=show>"
                    f"<input type=checkbox autocomplete=off name=clear-{name} value=yes aria-label='Remove the saved {label.split(' (')[0].lower()}'>Remove</label></div>")
        return f"{above}<label for={id}>{label}</label>{field}"

    def boxes(kind, prefix, keep=False):
        return "".join(box(f"{prefix}-{key}", key, label, example, rule, secret, kind=kind, keep=keep)
                       for key, label, _, secret, example, rule in TYPES[kind]["fields"])

    def name_box(id, what, example, refill):
        return box(id, "name", f"Name for this {what}", example, (r".*[A-Za-z0-9].*", "Needs a letter or a digit"),
                   more=f"{refill} maxlength=40 autocapitalize=off spellcheck=false")

    def add_form(kind):   # one form per kind; the picker above shows one at a time (CSS only, no script)
        t = TYPES[kind]
        usual = name if name and kind == chosen else "" if t["example"] in details else t["example"]   # a free name, ready to use
        refill = f" value='{html.escape(usual, quote=True)}'" if usual else ""
        return (f"<form class='card add f-{kind}' method=post action=/add><input type=hidden name=kind value={kind}>"
                + (f"<p class=hint>{t['hint']}</p>" if t.get("hint") else "")
                + f"{name_box(f'{kind}-n', t['label'].lower(), t['example'], refill)}{boxes(kind, kind)}"
                + ("" if t.get("tap_only") else level("tap")) + f"<button class=go>Add {t['label'].lower()}</button></form>")

    def row(k, v):
        if v.get("kind"):
            return item_row(k, v)
        n, f, lv = html.escape(k, quote=True), f"u-{k}", v["level"]   # names are [a-z0-9-], safe as ids
        slug = f"<small>{n}</small>" if "-" in n else ""
        return (f"<li><details name=rows{' open' if k == opened else ''}><summary><span class='ic {lv}'>{ICONS[lv]}</span>"
                f"<span class=tt><b>{n.replace('-', ' ').capitalize()}</b>{slug}</span><span class='pill {lv}'>{lv.capitalize()}</span>{ICONS['chev']}</summary>"
                f"<div class=body><form id={f} method=post action=/update><input type=hidden name=name value='{n}'>"
                f"{box(f'e-{n}-value', 'value', 'New value', '', secret=True, keep=True)}{level(lv, f)}<button class=go>Save</button></form>"
                f"<form class=del method=post action=/delete><input type=hidden name=name value='{n}'>"
                f"<label class=sure><input type=checkbox name=confirm value=yes required> I'm sure</label><button>Delete</button></form></div></details></li>")
    chosen = kind if kind in TYPES else "text"
    refill = f" value='{html.escape(name, quote=True)}'" if name and chosen == "text" else ""
    picks = [(k, t["label"]) for k, t in TYPES.items()] + [("text", "Other")]
    picker = ("<div class=kinds role=radiogroup aria-label='What are you adding?'>"
              + "".join(f"<label><input type=radio name=pick id=k-{k}{' checked' if k == chosen else ''}>{lbl}</label>" for k, lbl in picks) + "</div>")
    rows = ("<ul class=list>" + "".join(row(k, v) for k, v in sorted(details.items())) + "</ul>") if details \
        else "<p class=empty>Nothing here yet. Add the first detail below.</p>"
    return page("Quartermaster", f"<header class=bar><span class=brand>{ICONS['brand']}Quartermaster</span><nav>"
                f"<form method=post action=/forgot><button>Change password</button></form><form method=post action=/logout><button>Sign out</button></form></nav></header><main>{note}<h1>Your details</h1>"
                f"{rows}<h2>Add</h2><div class=adder>{picker}<form class='card add f-text' method=post action=/add><input type=hidden name=kind value=text>"
                f"{name_box('n', 'detail', 'number-plate', refill)}"
                f"{box('v', 'value', 'Value', 'Hidden as you type', ANY, True)}{level('tap')}<button class=go>Add detail</button></form>" + "".join(add_form(k) for k in TYPES) + "</div></main>")


def ui_app():
    from starlette.applications import Starlette
    from starlette.responses import RedirectResponse
    from starlette.routing import Route
    fails = []   # shortcut: login failures kept in memory, so a restart clears the lockout; fine for one person
    code = {}    # shortcut: the one live reset code is kept in memory, so a restart cancels it; ask for a new one

    def allowed(request, cfg):
        ip = request.client.host if request.client else ""
        try:
            return any(ipaddress.ip_address(ip) in ipaddress.ip_network(n) for n in cfg["ui_allow_from"])
        except ValueError:
            return False

    async def form(request):
        return {k: v[0] for k, v in urllib.parse.parse_qs((await request.body()).decode(), keep_blank_values=True).items()}

    def guard(handler, need_login=True):
        async def wrapped(request):
            cfg = config()
            if not allowed(request, cfg):
                log("ui_refused", ip=request.client.host if request.client else "", why="address")
                return page("Forbidden", "<h1>Not allowed</h1><p class=lead>Not from this address. This page only opens from your home network.</p>", 403)
            # Same-site forms only: a page on another site can't post here (Origin is sent on every browser POST)
            if request.method == "POST" and request.headers.get("origin") != f"https://{cfg['host']}:{cfg['ui_port']}":
                log("ui_refused", ip=request.client.host, why="origin", origin=request.headers.get("origin", "(none)")[:100])
                return page("Forbidden", "<h1>Not allowed</h1><p class=lead>That form didn't come from this page. Nothing was changed.</p><p><a href=/>Open Quartermaster</a></p>", 403)
            if need_login and not session_valid(cfg, request.cookies.get("av_session")):
                if request.method == "POST":
                    return RedirectResponse("/?expired=1", 303)   # a form sent after the session ended
                return login_page("<p class=err role=alert>Your session ended, so nothing was saved. Sign in and try again.</p>"
                                  if request.query_params.get("expired") else "")
            return await handler(request, cfg)
        return wrapped

    async def home(request, cfg):
        raw = request.cookies.get("av_note")   # set by the save just before this page (Post/Redirect/Get)
        q = urllib.parse.parse_qs(urllib.parse.unquote(raw)) if raw else {}
        note, opened = q.get("m", [""])[0], q.get("o", [""])[0]
        r = details_page(f"<p class=msg role=status>{html.escape(note)}</p>" if note else "", opened)
        if raw:
            r.delete_cookie("av_note", secure=True, httponly=True, samesite="strict")
        return r

    async def login(request, cfg):
        now = time.time()
        fails[:] = [t for t in fails if now - t < SESSION_SECONDS]
        if len(fails) >= MAX_FAILS:
            log("ui_login", outcome="locked", ip=request.client.host)
            return login_page("<p class=err role=alert>Too many wrong passwords. Try again in 15 minutes.</p>", 429)
        f = await form(request)
        if not (cfg["ui"].get("password") and check_password(f.get("password", ""), cfg["ui"]["password"])):
            fails.append(now)
            log("ui_login", outcome="wrong", ip=request.client.host)
            if len(fails) == MAX_FAILS:
                try:
                    notify(cfg, f"{MAX_FAILS} wrong passwords on the web page from {request.client.host}. Login locked for 15 minutes.")
                except Exception:
                    pass   # the lockout holds whether or not the notice goes out
            return login_page("<p class=err role=alert>Wrong password.</p>", 401)
        fails.clear()
        log("ui_login", outcome="ok", ip=request.client.host)
        return with_session(RedirectResponse("/", 303), session_cookie(cfg))

    async def forgot(request, cfg):
        now = time.time()
        if code and now - code["sent"] < CODE_SECONDS:
            return reset_page("<p class=err role=alert>A code was sent less than 10 minutes ago. Use that one.</p>")
        digits = f"{secrets.randbelow(10 ** 6):06d}"
        try:
            notify(cfg, f"Web page code: {digits}. It sets a new web page password and works for 10 minutes. Didn't ask? Ignore it.")
        except Exception:
            log("ui_reset", outcome="not sent", ip=request.client.host)
            return login_page("<p class=err role=alert>Couldn't send a code: the notice bot isn't working. Use the command line instead.</p>", 503)
        code.clear()
        code.update(hash=hashlib.sha256(digits.encode()).hexdigest(), sent=now, tries=0)
        log("ui_reset", outcome="code sent", ip=request.client.host)
        return reset_page()

    async def reset(request, cfg):
        f = await form(request)
        if not code or time.time() - code["sent"] >= CODE_SECONDS or code["tries"] >= CODE_TRIES:
            return login_page("<p class=err role=alert>No code is active. Ask for a new one.</p>", 400)
        if not hmac.compare_digest(hashlib.sha256(f.get("code", "").encode()).hexdigest(), code["hash"]):
            code["tries"] += 1
            log("ui_reset", outcome="wrong code", ip=request.client.host)
            return reset_page("<p class=err role=alert>Wrong code.</p>", 401)
        if f.get("password") != f.get("again"):
            return reset_page("<p class=err role=alert>The two passwords don't match.</p>", 400)
        try:
            set_password(f.get("password", ""), by="ui")
        except VaultError as e:
            return reset_page(f"<p class=err role=alert>{html.escape(str(e))}</p>", 400)
        code.clear()
        fails.clear()
        try:
            notify(cfg, "The web page password was changed. Every signed-in session has ended.")
        except Exception:
            pass
        return page("Quartermaster: password set", "<h1>Password set</h1><p class=lead>Sign in with the new one.</p><p><a href=/>Sign in</a></p>", cookie="")

    async def logout(request, cfg):
        return page("Quartermaster: signed out", "<h1>Signed out</h1><p class=lead>Your session has ended.</p><p><a href=/>Sign in</a></p>", cookie="")

    async def missing(request, exc):   # unknown address, or a form address opened as a link
        return page("Quartermaster: not found", "<h1>Not found</h1><p class=lead>Nothing lives at this address.</p>"
                    "<p><a href=/>Open Quartermaster</a></p>", 404)

    async def broken(request, exc):
        return page("Quartermaster: error", "<h1>Something went wrong</h1><p class=lead>Open the page again to see what was saved. "
                    "If it keeps happening, check the service's log.</p><p><a href=/>Open Quartermaster</a></p>", 500)

    def write(action):
        async def handler(request, cfg):
            f = await form(request)
            try:
                note = action(f)
            except VaultError as e:
                says = html.escape(str(e)[:1].upper() + str(e)[1:])
                if action is do_add:   # values never go back into the page, so say that they're gone
                    return details_page(name=f.get("name", ""), kind=f.get("kind", "text"), wrong=e.field,
                                        failed=f"<p class=err role=alert>{says}. Nothing you typed was kept, so fill in the form again.</p>")
                if e.field:   # a row's box
                    return details_page(opened=f["name"], wrong=e.field,
                                        failed=f"<p class=err role=alert>{says}. Nothing was saved, so type your changes again.</p>")
                return details_page(f"<p class=err role=alert>{says}</p>", f.get("name", ""))
            r = RedirectResponse("/", 303)   # so reloading the page can't send the form twice
            r.set_cookie("av_note", urllib.parse.quote(urllib.parse.urlencode({"m": note, "o": f.get("name", "")}), safe=""),
                         max_age=60, secure=True, httponly=True, samesite="strict")
            return r
        return handler

    def do_add(f):
        f["name"] = re.sub(r"[^a-z0-9]+", "-", re.sub("['’]", "", f.get("name", "").lower())).strip("-")   # "My Card" is saved as my-card
        kind = f.get("kind", "text")
        if kind != "text":
            set_item(kind, f.get("name", ""), f, f.get("level", "tap"))
            return f"Added {f['name']}."
        if f.get("name", "") in load(DETAILS):
            raise VaultError(f"{f['name']} already exists. Change it in its row")
        set_detail(f.get("name", ""), f.get("level", ""), f.get("value", ""), by="ui")
        return f"Added {f['name']} ({f['level']})."

    def do_update(f):
        if f.get("kind"):
            set_item(f["kind"], f.get("name", ""), f, f.get("level", ""), edit=True)
            return f"Updated {f['name']}."
        value = f.get("value") or None   # blank: keep the current value, change only the level
        set_detail(f.get("name", ""), f.get("level", ""), value, by="ui")
        return f"Updated {f['name']}: {'new value, ' if value else ''}{f['level']}."

    def do_delete(f):
        if f.get("confirm") != "yes":
            raise VaultError("to delete, tick “I'm sure” first")
        remove_detail(f.get("name", ""), by="ui")
        return f"Deleted {f['name']}."

    return Starlette(routes=[
        Route("/", guard(home), methods=["GET"]),
        Route("/login", guard(login, need_login=False), methods=["POST"]),
        Route("/logout", guard(logout), methods=["POST"]),
        Route("/forgot", guard(forgot, need_login=False), methods=["POST"]),
        Route("/reset", guard(reset, need_login=False), methods=["POST"]),
        Route("/add", guard(write(do_add)), methods=["POST"]),
        Route("/update", guard(write(do_update)), methods=["POST"]),
        Route("/delete", guard(write(do_delete)), methods=["POST"]),
    ], exception_handlers={404: missing, 405: missing, 500: broken})


def ui():
    import uvicorn
    cfg = config()
    # shortcut: the page relies on ui_allow_from + password; who can reach it is the front door's job (Tailscale later, ADR-005)
    uvicorn.run(ui_app(), host="0.0.0.0", port=cfg["ui_port"], ssl_certfile=cfg["ui_cert"], ssl_keyfile=cfg["ui_key"], log_level="warning")


# --- command line ----------------------------------------------------------------------------------
def cli(args):
    if args[:1] == ["set"] and len(args) == 3:
        value = getpass.getpass(f"Value for {args[1]} (not shown): ") if sys.stdin.isatty() else sys.stdin.read()
        set_detail(args[1], args[2], value)
        print(f"Saved {args[1]} ({args[2]}).")
    elif args[:1] == ["rm"] and len(args) == 2:
        remove_detail(args[1])
        print(f"Removed {args[1]}.")
    elif args == ["password"]:
        set_password(getpass.getpass("New web page password (not shown): ") if sys.stdin.isatty() else sys.stdin.read().strip())
        print("Password set. Any signed-in session has ended.")
    elif args == ["ui-cert"]:
        print("New web page certificate: trust it again on each device." if ui_cert() else "Web page certificate is current.")
    elif args == ["ls"]:
        for k, v in sorted(load(DETAILS).items()):
            print(f"{k}\t{v['level']}" + (f"\t{summary(v['kind'], v['value'])}" if v.get("kind") else ""))
    elif args[:1] == ["token"] and (len(args) == 2 or args[2:] in (["fill"], ["ask"], ["checkout"])):
        token, kind = secrets.token_urlsafe(32), {"fill": "fillers", "ask": "askers", "checkout": "checkers"}.get(args[-1] if len(args) == 3 else "", "agents")
        c = load(CONFIG)
        c[kind] = {h: a for h, a in c.get(kind, {}).items() if a != args[1]}   # one token per agent and kind: a new one replaces the old
        c[kind][digest(token)] = args[1]
        save(CONFIG, c)
        log("token", agent=args[1], **({"kind": args[2]} if len(args) == 3 else {}))
        print(token)
    elif args in (["lock"], ["unlock"]):
        set_lock(args == ["lock"], "cli")
        witness()   # now: this process exits before log()'s background send would run
        print("Locked: every agent request is refused." if args == ["lock"] else "Unlocked.")
    elif args[:1] == ["verify-log"] and len(args) <= 2:
        heads = []
        if len(args) == 2:
            with open(args[1]) as f:
                heads = re.findall(r"\b[0-9a-f]{64}\b", f.read())
        ok, msg = verify_log(heads)
        print(msg)
        if not ok:
            sys.exit(1)
    elif args == ["encrypt"]:
        with open(DETAILS) if os.path.exists(DETAILS) else open(os.devnull) as f:
            plain = "sealed" not in (f.read() or '{"sealed": 1}')
        if plain:
            save(DETAILS, load(DETAILS))
        print("details.json encrypted." if plain else "details.json is already encrypted (or absent).")
    else:
        print(__doc__)
        sys.exit(2)


def main():
    try:
        if sys.argv[1:] == ["serve"]:
            serve()
        elif sys.argv[1:] == ["ui"]:
            ui()
        else:
            cli(sys.argv[1:])
    except VaultError as e:
        sys.exit(f"quartermaster: {e}")


if __name__ == "__main__":
    main()
