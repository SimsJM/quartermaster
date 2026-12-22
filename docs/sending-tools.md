# Writing a sending tool

A **sending tool** is code that runs beside an agent and does something on its behalf: sends an email, submits a form, books a table. It is not the model. It holds the agent's **fill token** (`quartermaster token AGENT fill`), and the model must never be able to read that token: keep it in the tool's own environment, out of anything the agent's file or shell tools can reach.

The pattern, for any tool:

1. The model writes Placeholders, never values: `Passport: {{passport.number}}`.
2. Before asking the owner to approve, the tool calls `/fill` with `preview: true`. That refuses unknown names and cards up front, and tells the tool which Details and Levels are involved.
3. The tool shows the owner what will be sent, to whom, and the list of Placeholders, and waits for their approval in the tool's own approval step.
4. Only then does the tool call `/fill` with `preview: false`. For a Tap Detail, Quartermaster now asks the owner on its own bot, naming `to`, and the call waits (up to 2 minutes) for the answer.
5. The tool sends the filled text and never returns it to the model.
6. Anything the tool later gives the model to read (a sent copy, a reply) goes through `/redact` first.

## Where the tool runs: the part that matters most

The fill token is the key to every Tap Detail the owner approves. If the model can read it, the model can call `/fill` itself and read the values in the reply, and Quartermaster can't tell the difference. So the tool must run where the agent's own file, shell and code tools can't reach:

- **Another user at least.** Run the tool as its own system user, with the token in a file only that user can read (`chmod 600`), and run the agent as a different user. Better: another container or VM.
- **Not as a command the agent runs.** A script the agent starts with the token in its environment hands the agent the token. The agent should call the tool over a boundary it can't cross: an MCP server, or a small HTTP service.
- **Not on an internet-facing browser host.** A browser that opens arbitrary pages is the box most likely to be taken over; don't keep a fill token there.
- **Check it.** As the agent's user, try to read the token file and the tool's environment (`/proc/<pid>/environ`). Both must fail.

The example below is the logic only. `approve` and `deliver` are yours: your own approval step (a button in your chat, a prompt in your agent's client) and your mail or form code.

## Example (Python, standard library only)

```python
import json, os, ssl, urllib.request, urllib.error

QM_URL = os.environ["QUARTERMASTER_URL"]            # e.g. https://192.168.1.30:8443
QM_TOKEN = os.environ["QUARTERMASTER_FILL_TOKEN"]   # the fill token, not the MCP token
QM_CERT = os.environ["QUARTERMASTER_CERT"]          # a copy of /etc/quartermaster/cert.pem


def quartermaster(path, body):
    req = urllib.request.Request(
        QM_URL.rstrip("/") + path, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {QM_TOKEN}", "Content-Type": "application/json"})
    try:
        # 150 s: a Tap Detail waits up to 2 minutes for the owner's tap
        with urllib.request.urlopen(req, timeout=150, context=ssl.create_default_context(cafile=QM_CERT)) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise RuntimeError(json.loads(e.read() or b"{}").get("error", f"HTTP {e.code}")) from None


def send_email(to, subject, body, approve, deliver):
    """approve(summary) -> bool is your own approval step; deliver(to, subject, body) sends it."""
    preview = quartermaster("/fill", {"texts": [subject, body], "to": to, "preview": True})
    lines = [f"{d['placeholder']} ({d['level']})" for d in preview["details"]]
    if not approve(f"Send to {to}: {subject!r}" + ("\nFilled in after you approve:\n" + "\n".join(lines) if lines else "")):
        return "not sent"
    if preview["details"]:
        subject, body = quartermaster("/fill", {"texts": [subject, body], "to": to})["texts"]   # raises on Deny
    deliver(to, subject, body)
    return "sent"   # never return the filled text to the model


def for_the_model(texts):
    """Anything the model will read: stored values come back as their Placeholders."""
    return quartermaster("/redact", {"texts": texts})["texts"]
```

## Rules a sending tool must keep

- **Fail closed.** If Quartermaster can't be reached, or `/fill` refuses, send nothing.
- **Fill only after your own approval,** and only for the recipients that approval named.
- **Never return filled text to the model,** and never log it.
- **Refuse Placeholders in places you can't fill safely,** for example an HTML-only body or an attachment, rather than sending them unfilled.
- **Redact everything the model reads back** from the destination you sent to.
