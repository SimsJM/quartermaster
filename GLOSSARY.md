# Glossary

The words Quartermaster uses in code, UI text, messages and docs. Use these; avoid the words under _Avoid_.

| Term | Meaning | Avoid |
|---|---|---|
| **Detail** | One item you keep in Quartermaster: a passport, a card, an address, a number plate. Has a name, a Level and a value. | secret, credential, entry |
| **Kind** | What sort of Detail it is: card, address, contact, passport, licence, or free text. Sets its fields and checks. | type (in UI text) |
| **Level** | How an agent may get a Detail: Open or Tap. | permission, tier |
| **Open** | An agent may read it with `get_detail`; logged. | public |
| **Tap** | Never given to an agent; filled into a message through its Placeholder, only after you tap Approve on Quartermaster's bot, each time. | protected |
| **Approval** | Your Approve or Deny on a message from Quartermaster's own Telegram bot. The only thing that releases a Tap Detail. Also your answer to a request from Scout, which releases nothing here. | consent, confirmation |
| **Lock** | The kill switch: while Quartermaster is locked, every agent request is refused. Set by `/lock` on the bot, cleared by `/unlock`. | pause, freeze |
| **Witness** | A server outside Quartermaster (a Gotify app) that keeps the log's latest hash. Quartermaster can post to it but not delete from it. | anchor, notary |
| **Agent** | An AI assistant that asks Quartermaster for Details over MCP. | bot (the bot is Quartermaster's own) |
| **Sending tool** | Code that runs beside an agent and sends things for it (an email server, a form filler). Not the model. | plugin |
| **Placeholder** | `{{name}}` or `{{name.field}}`, written by an agent in place of a value. | token, variable |
| **Fill** | Replacing Placeholders with values at the moment a message is sent, by the sending tool, after approval. | inject, substitute |
| **Redact** | Turning stored values in text back into their Placeholders before an agent reads it. | mask, scrub |
| **MCP token** | An agent's bearer token for the MCP tools. | API key |
| **Ask token** | Scout's bearer token for `/ask`. It can ask you to approve something in Scout, and nothing else. | |
| **Checkout token** | Scout's bearer token for `/checkout`. It can hand a checkout over to the till, and nothing else. | |
| **Till** | `till.py`: the one process that touches a payment page. It reads the page, and gets the card only after you tap Pay. | |
| **Fill token** | An agent's separate bearer token for `/fill` and `/redact`, held by its sending tool. | |
