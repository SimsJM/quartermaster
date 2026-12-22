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

## Example

[`examples/send_email.py`](../examples/send_email.py) is a working sending tool for email, standard library only (about 90 lines): `send_email(to, subject, body, approve, deliver)` does steps 2 to 5, `for_the_model(texts)` does step 6, and `smtp_deliver` sends over SMTP with STARTTLS. `approve` is your own approval step: a button in your chat, or a prompt in your agent's client. Run by hand, it asks in the terminal:

```bash
QUARTERMASTER_URL=https://192.168.1.30:8443 QUARTERMASTER_FILL_TOKEN=… QUARTERMASTER_CERT=cert.pem \
SMTP_HOST=smtp.example.com SMTP_USER=… SMTP_PASSWORD=… MAIL_FROM=me@example.com \
python3 examples/send_email.py bookings@hotel.example "Booking" < body.txt
```

The end-to-end test drives it against a real Quartermaster: both approvals, a Deny at each step, and the agent never getting the filled text.

## Rules a sending tool must keep

- **Fail closed.** If Quartermaster can't be reached, or `/fill` refuses, send nothing.
- **Fill only after your own approval,** and only for the recipients that approval named.
- **Never return filled text to the model,** and never log it.
- **Refuse Placeholders in places you can't fill safely,** for example an HTML-only body or an attachment, rather than sending them unfilled.
- **Redact everything the model reads back** from the destination you sent to.
