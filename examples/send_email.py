#!/usr/bin/env python3
"""An example sending tool: an email whose Placeholders Quartermaster fills after two approvals, sent over SMTP.

The agent writes {{passport.number}}, never the value. This tool shows the owner the email and the Placeholders and
waits for their yes; for a Tap Detail, Quartermaster then asks on its own bot. Only then is the email filled and
sent. The agent gets back "sent" or "not sent", never the filled text. Standard library only.

Run it where the agent can't read its environment: see docs/sending-tools.md, "Where the tool runs".
Environment: QUARTERMASTER_URL (https://<host>:8443), QUARTERMASTER_FILL_TOKEN, QUARTERMASTER_CERT (a copy of
cert.pem), SMTP_HOST, SMTP_PORT (default 587, STARTTLS), SMTP_USER, SMTP_PASSWORD, MAIL_FROM.

Try it by hand, approving in the terminal (an agent's tool would ask in the owner's chat instead):
    python3 send_email.py bookings@hotel.example "Booking" < body.txt
"""
import json, os, smtplib, ssl, sys, urllib.error, urllib.request
from email.message import EmailMessage


def quartermaster(path, body):
    """POST to Quartermaster with the fill token; raises RuntimeError with its reason on any refusal."""
    req = urllib.request.Request(
        os.environ["QUARTERMASTER_URL"].rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {os.environ['QUARTERMASTER_FILL_TOKEN']}", "Content-Type": "application/json"})
    ctx = ssl.create_default_context(cafile=os.environ["QUARTERMASTER_CERT"])
    try:
        with urllib.request.urlopen(req, timeout=150, context=ctx) as r:   # a Tap Detail waits up to 2 minutes for the tap
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise RuntimeError(json.loads(e.read() or b"{}").get("error", f"HTTP {e.code}")) from None


def send_email(to, subject, body, approve, deliver):
    """approve(summary) -> bool is the owner's own approval step; deliver(to, subject, body) sends.
    Fails closed: any refusal from Quartermaster raises, and nothing is sent."""
    preview = quartermaster("/fill", {"texts": [subject, body], "to": to, "preview": True})   # unknown names and cards refused here
    lines = [f"{d['placeholder']} ({d['level']})" for d in preview["details"]]
    summary = f"Send to {to}: {subject!r}\n\n{body}" + ("\n\nFilled in after you approve:\n" + "\n".join(lines) if lines else "")
    if not approve(summary):
        return "not sent"
    if preview["details"]:
        subject, body = quartermaster("/fill", {"texts": [subject, body], "to": to})["texts"]   # raises on Deny or no answer
    deliver(to, subject, body)
    return "sent"   # never the filled text: the agent must not see it


def for_the_model(texts):
    """Anything the agent will read back (a sent copy, a reply): stored values turned back into Placeholders."""
    return quartermaster("/redact", {"texts": texts})["texts"]


def smtp_deliver(to, subject, body):
    msg = EmailMessage()   # refuses a newline in a header, so `to` and `subject` can't add recipients
    msg["From"], msg["To"], msg["Subject"] = os.environ["MAIL_FROM"], to, subject
    msg.set_content(body)
    with smtplib.SMTP(os.environ["SMTP_HOST"], int(os.environ.get("SMTP_PORT", "587")), timeout=30) as s:
        s.starttls(context=ssl.create_default_context())
        s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        s.send_message(msg)


def ask_in_terminal(summary):
    with open("/dev/tty") as tty:   # stdin carries the body
        print(f"{summary}\n\nSend? [y/N] ", end="", flush=True)
        return tty.readline().strip().lower() == "y"


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: send_email.py TO SUBJECT < body.txt")
    print(send_email(sys.argv[1], sys.argv[2], sys.stdin.read(), ask_in_terminal, smtp_deliver))
