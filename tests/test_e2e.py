#!/usr/bin/env python3
"""Round-trip test of Quartermaster over real HTTPS and MCP protocol 2026-07-28.

Runs the server in this process with a throwaway config, a self-signed cert and Telegram faked, then plays the
agent. Needs openssl on PATH. From a checkout: python -I tests/test_e2e.py quartermaster.py
"""
import asyncio, importlib.util, json, os, socket, subprocess, sys, tempfile, threading, time

spec = importlib.util.spec_from_file_location("quartermaster", sys.argv[1])
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

tmp = tempfile.mkdtemp()
V.ETC, V.CONFIG, V.DETAILS, V.LOG, V.LOCKED = tmp, f"{tmp}/config.json", f"{tmp}/details.json", f"{tmp}/log", f"{tmp}/locked"
port = 18443
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                "-subj", "/CN=quartermaster-test", "-addext", "subjectAltName=IP:127.0.0.1",
                "-keyout", f"{tmp}/key.pem", "-out", f"{tmp}/cert.pem"], check=True, capture_output=True)
V.save(V.CONFIG, {"port": port, "host": "127.0.0.1", "allow_from": ["127.0.0.1"], "cert": f"{tmp}/cert.pem", "key": f"{tmp}/key.pem"})
V.save(V.DETAILS, {"plate": {"value": "AB12 CDE", "level": "open"}, "passport": {"value": "123456789", "level": "tap"}})
V.set_item("card", "shop-card", {"number": "4111 1111 1111 1111", "expiry": "08/30", "cvv": "737", "postcode": "SW1A 1AA", "holder": "A Person"})
V.set_item("passport", "passport2", {"number": "123456789", "expiry": "14/03/2031", "nationality": "British", "holder": "A Person"}, level="open")
import io, contextlib
out = io.StringIO()
with contextlib.redirect_stdout(out):
    V.cli(["token", "ada"])
TOKEN = out.getvalue().strip()
asked, answers = [], []   # Quartermaster's own bot, faked: the agent's client can no longer answer (ADR-008)
V.approve = lambda cfg, text, **about: asked.append(text) or answers.pop(0)

threading.Thread(target=V.serve, daemon=True).start()
for _ in range(50):
    try:
        socket.create_connection(("127.0.0.1", port), 0.2).close()
        break
    except OSError:
        time.sleep(0.2)

import httpx2
import mcp_types as T
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def call(token, tool, args, answer=None):
    """One tool call as an agent; answer = accept / decline / cancel for any prompt. Returns (text, prompts)."""
    async def never(ctx, params):
        raise AssertionError("the newer protocol must not call back")
    prompts = []
    client = httpx2.AsyncClient(verify=f"{tmp}/cert.pem", headers={"Authorization": f"Bearer {token}"})
    async with streamable_http_client(f"https://127.0.0.1:{port}/mcp", http_client=client) as (r, w):
        async with ClientSession(r, w, elicitation_callback=never) as s:
            await s.discover()
            assert s.protocol_version == "2026-07-28", s.protocol_version
            res = await s.call_tool(tool, args, allow_input_required=True)
            for _ in range(3):
                if not isinstance(res, T.InputRequiredResult):
                    break
                prompts += [q.params.message for q in res.input_requests.values()]
                answers = {k: T.ElicitResult(action=answer, content={} if answer == "accept" else None) for k in res.input_requests}
                res = await s.call_tool(tool, args, input_responses=answers, request_state=res.request_state, allow_input_required=True)
            return "\n".join(c.text for c in res.content), prompts


def run(*a, **k):
    return asyncio.run(call(*a, **k))


out = io.StringIO()
with contextlib.redirect_stdout(out):
    V.cli(["token", "ada"])   # minted while the server runs: must work at once, and the old one must stop
OLD, TOKEN = TOKEN, out.getvalue().strip()
try:
    run(OLD, "list_details", {})
    raise AssertionError("a replaced token must be refused")
except AssertionError:
    raise
except Exception:
    pass
print("new token works without a restart; the old one is refused")

text, prompts = run(TOKEN, "list_details", {})
assert "passport" in text and "123456789" not in text and "AB12" not in text and not prompts, text
print("list: names and levels only")

text, prompts = run(TOKEN, "get_detail", {"name": "plate"})
assert "AB12 CDE" in text and not prompts, text
print("open detail: given, no prompt")

answers.append(True)   # even if the person would approve, nobody is asked and nothing is given (ADR-010)
text, prompts = run(TOKEN, "get_detail", {"name": "passport"}, answer="accept")
assert not prompts and "123456789" not in text and "never given" in text and "placeholder" in text and not asked, text
answers.clear()
print("tap detail: never given to an agent, nobody asked, pointed at the placeholder")

text, prompts = run(TOKEN, "get_detail", {"name": "shop-card"}, answer="accept")
assert "4111" not in text and "737" not in text and "never given" in text and "checkout" in text and not asked, text
print("card: never given to an agent, and nobody is asked")

text, prompts = run(TOKEN, "get_detail", {"name": "passport2"})
assert '"kind": "passport"' in text and "14/03/2031" in text and not prompts, text
text, _ = run(TOKEN, "list_details", {})
assert "{{passport2.number}}" in text and "{{plate}}" in text and "{{shop-card" not in text, text
assert '"kind": "card"' in text and '"kind": "passport"' in text and "4111" not in text, text
print("structured details: kind shown in the list, the whole record given when allowed")

text, prompts = run(TOKEN, "get_detail", {"name": "nope"}, answer="accept")
assert not prompts and "no detail called" in text, text
print("unknown name: refused, no prompt")

try:
    run("wrong-token", "list_details", {})
    raise AssertionError("a wrong token must be refused")
except Exception as e:
    assert "403" in repr(e) or "forbidden" in repr(e).lower() or isinstance(e, BaseExceptionGroup), repr(e)
print("wrong token: refused")

# placeholders over HTTPS (ADR-006): the fill token works only on /fill and /redact, the MCP token only on /mcp
out = io.StringIO()
with contextlib.redirect_stdout(out):
    V.cli(["token", "ada", "fill"])
FILL = out.getvalue().strip()


def post(path, token, body):
    r = httpx2.post(f"https://127.0.0.1:{port}{path}", json=body, verify=f"{tmp}/cert.pem", headers={"Authorization": f"Bearer {token}"})
    return r.status_code, (r.json() if r.headers.get("content-type") == "application/json" else r.text)


assert post("/fill", TOKEN, {"texts": ["{{plate}}"], "to": "x@y"})[0] == 403, "the MCP token must not fill"
# Scout's token (ADR-012) works only on /ask, and nothing else works there
out = io.StringIO()
with contextlib.redirect_stdout(out):
    V.cli(["token", "scout", "ask"])
ASK = out.getvalue().strip()
request = {"version": 1, "id": "r1", "agent": "ada", "action": "open", "url": "https://shop.example/k", "host": "shop.example", "site": "shop.example",
           "reason": "", "text": "", "answers": ["once", "always", "no"], "seconds": 10}
V.ask_person = lambda cfg, text, buttons, seconds, otherwise, **about: "w"
assert post("/ask", ASK, request) == (200, {"version": 1, "id": "r1", "answer": "always"})
assert post("/ask", ASK, {**request, "version": 9})[0] == 400 and post("/ask", ASK, [])[0] == 400
for path, token in (("/ask", TOKEN), ("/ask", FILL), ("/fill", ASK), ("/redact", ASK)):
    assert post(path, token, request)[0] == 403, f"{path} with the wrong token"
try:
    run(ASK, "list_details", {})
    raise SystemExit("Scout's token must not reach the tools")
except Exception:
    pass
V.set_lock(True, "test")
assert post("/ask", ASK, request)[0] == 423
V.set_lock(False, "test")
print("scout: its token only asks; locked means refused")
try:
    run(FILL, "list_details", {})
    raise AssertionError("the fill token must not reach the tools")
except AssertionError:
    raise
except Exception:
    pass
print("tokens: the fill token can't use the tools, the MCP token can't fill")
n = len(asked)
s, r = post("/fill", FILL, {"texts": ["Hi", "Passport {{passport2.number}}, car {{plate}}"], "to": "bookings@hotel.example", "preview": True})
assert s == 200 and r == {"details": [{"placeholder": "{{passport2.number}}", "level": "open"}, {"placeholder": "{{plate}}", "level": "open"}]}, r
s, r = post("/fill", FILL, {"texts": ["Hi", "Passport {{passport2.number}}, car {{plate}}"], "to": "bookings@hotel.example"})
assert s == 200 and r["texts"] == ["Hi", "Passport 123456789, car AB12 CDE"] and len(asked) == n, r   # open details: no approval
answers.append(False)
s, r = post("/fill", FILL, {"texts": ["Ref {{passport}}"], "to": "bookings@hotel.example"})
assert s == 400 and "not approved" in r["error"] and "bookings@hotel.example" in asked[-1], (s, r, asked)
answers.append(True)
s, r = post("/fill", FILL, {"texts": ["Ref {{passport}}"], "to": "bookings@hotel.example"})
assert s == 200 and r["texts"] == ["Ref 123456789"] and len(asked) == n + 2, (r, asked)
s, r = post("/fill", FILL, {"texts": ["{{shop-card.number}}"], "to": "x@y"})
assert s == 400 and "card" in r["error"], r
s, r = post("/fill", FILL, {"texts": ["{{plate}}"]})
assert s == 400 and "where" in r["error"], r
print("fill: preview names each detail and level; filled after; cards and a missing destination refused")
s, r = post("/redact", FILL, {"texts": ["> Your car AB12CDE and passport 123 456 789 are booked"]})
assert s == 200 and r["texts"] == ["> Your car {{plate}} and passport {{passport}} are booked"], r
print("redact: stored values come back as placeholders")
raw = open(V.DETAILS).read()
assert "AB12" not in raw and "123456789" not in raw and "4111" not in raw and '"sealed"' in raw
print("details.json is encrypted")

# examples/send_email.py, the example sending tool, against this server
os.environ.update(QUARTERMASTER_URL=f"https://127.0.0.1:{port}", QUARTERMASTER_FILL_TOKEN=FILL, QUARTERMASTER_CERT=f"{tmp}/cert.pem",
                  SMTP_HOST="smtp.test", SMTP_USER="u", SMTP_PASSWORD="p", MAIL_FROM="me@test")
spec = importlib.util.spec_from_file_location("send_email", os.path.join(os.path.dirname(os.path.abspath(sys.argv[1])), "examples", "send_email.py"))
mail = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mail)
sent, shown = [], []
owner = lambda yes: lambda summary: shown.append(summary) or yes
deliver = lambda *m: sent.append(m)
body = "Passport: {{passport}}. Plate: {{plate}}."
n = len(asked)
assert mail.send_email("bookings@hotel.example", "Booking", body, owner(False), deliver) == "not sent" and not sent and len(asked) == n, \
    "the owner's own no: nothing filled, nothing asked on the bot, nothing sent"
assert "{{passport}} (tap)" in shown[-1] and "123456789" not in shown[-1], shown[-1]
answers.append(False)
try:
    mail.send_email("bookings@hotel.example", "Booking", body, owner(True), deliver)
    raise AssertionError("a Deny on the bot must refuse")
except RuntimeError as e:
    assert "not approved" in str(e) and not sent, e
answers.append(True)
result = mail.send_email("bookings@hotel.example", "Booking", body, owner(True), deliver)
assert result == "sent" and sent == [("bookings@hotel.example", "Booking", "Passport: 123456789. Plate: AB12 CDE.")], (result, sent)
assert mail.for_the_model(["Copy: 123456789"]) == ["Copy: {{passport}}"]
class FakeSMTP:   # smtp_deliver builds a real message and talks STARTTLS, then login, then send
    def __init__(self, host, port, timeout):
        self.calls = [("connect", host, port)]
        FakeSMTP.last = self
    def __enter__(self):
        return self
    def __exit__(self, *a):
        pass
    def starttls(self, context):
        self.calls.append(("starttls",))
    def login(self, user, password):
        self.calls.append(("login", user))
    def send_message(self, msg):
        self.calls.append(("send", msg["To"], msg["Subject"], msg.get_content().strip()))
mail.smtplib.SMTP = FakeSMTP
mail.smtp_deliver("bookings@hotel.example", "Booking", "Passport: 123456789.")
assert FakeSMTP.last.calls == [("connect", "smtp.test", 587), ("starttls",), ("login", "u"), ("send", "bookings@hotel.example", "Booking", "Passport: 123456789.")], FakeSMTP.last.calls
try:
    mail.smtp_deliver("a@b.example\nBcc: thief@evil.example", "Booking", "x")
    raise AssertionError("a newline in To must not add a recipient")
except ValueError:
    pass
print("example sending tool: two approvals, a no at either step sends nothing, the agent gets only 'sent'")

V.set_lock(True, "test")   # the kill switch (ADR-009), over real HTTPS
n = len(asked)
s, r = post("/fill", FILL, {"texts": ["{{plate}}"], "to": "x@y"})
assert s == 423 and "locked" in r["error"], (s, r)
assert post("/redact", FILL, {"texts": ["AB12CDE"]})[0] == 423
for tool, args in (("list_details", {}), ("get_detail", {"name": "plate"})):
    text, _ = run(TOKEN, tool, args)   # connects fine: clients mustn't give up on Quartermaster while it's locked
    assert "locked by its owner" in text and "AB12" not in text and "passport" not in text, text
assert len(asked) == n, "nothing is asked while locked"
V.set_lock(False, "test")
text, _ = run(TOKEN, "get_detail", {"name": "plate"})
assert "AB12 CDE" in text, text
print("lock: MCP connects but every tool refuses; fill and redact get 423; all back after unlock")

log = V.log_text()
assert '"filled"' in log and "bookings@hotel.example" in log
assert "4111111111111111" not in log and "737" not in log and "123456789" not in log and "AB12" not in log and '"refused"' in log and '"declined"' in log, log
assert '"why": "locked"' in log and '"event": "unlock"' in log, log
ok, msg = V.verify_log()
assert ok and "chained from line 1" in msg, msg
print("log: every call, no values, and the hash chain holds")
print("e2e ok")
