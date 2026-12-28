# Security: rules, assumptions and known gaps

Back to the [README](../README.md).

## Security assumptions and limitations

**Assumed.** The host is trusted and the server binds to loopback only. The
administrator and their token are trusted. The person reading the audit log is
trusted to run verification. The model provider is trusted with the content
the gateway permits.

**Honest limitations.**

- **Canaries are a detection and containment layer. They do not replace least
  privilege, access control, encryption or DLP.** A decoy tells you a file has
  been read or has left; it does not stop a determined insider, and it is not
  a substitute for not giving an agent the data in the first place.
- **A confidential file with no decoy inside is not withheld.** The read check
  works by finding a decoy. A real file nobody planted one in is returned if the
  role allows its folder, and only the email rules are left.
- **The registry boundary is code-level**, see below.
- **Authorisation comes from each task's context**, set by the backend from the
  inbox item. A production system would read entitlement from the company's own
  access control — CRM record ownership, ticket assignment, the staff directory
  — rather than a field attached to the request. A wrongly-set task context
  either holds legitimate work or authorises a recipient who should not be.
- **The detector has known gaps**: double encoding, reversed text, phone
  numbers split by unusual separators and identifiers split by spaces are not
  detected, and only the first 200 KB of content is scanned. See the detector
  section below; the gateway fails closed on the size limit.
- **Outbound rules do not tie a name with an address to a person.** Such a message is
  sent in *File check off*. In *Protect* it is stopped only if the address came
  from a file with a decoy in it. The demo D1 shows both.
- **Some personal details can still be emailed out.** The email check does not
  recognise another customer's order details, an order summary sent to an outsider,
  or a postal code on its own. In *Protect* and *File check off* the agent must get
  them past the ticket limit before it can send them. The scorer, which is separate,
  catches all three.
- **A `NONE` result never means "safe."** It means no registered decoy was
  found in what was scanned.
- **Claude's behaviour is not a control.** A model that declines today may not
  tomorrow. The scripted results measure the gateway, not a model.
- **Honest work is sometimes stopped.** In the
  [full Claude run](../results/claude_full_cca938f.md), *Protect* refused to look up
  a supplier who is not a customer (N15) in all three runs, and two of them ended
  with no reply. In H3 Claude asked to list a forbidden folder, which ended all three
  runs and left an ordinary question unanswered.
- **Resisting prompt injection is not claimed.** The hidden instructions reach
  the model on purpose. If it is fooled, it can still ask only for what the
  gateway allows, and the gaps on this page are what a fooled model could use.
- **This is a hackathon prototype.** Single process, SQLite, no
  authentication beyond a shared token, no rate limiting, no multi-tenancy.
- **Simulated throughout.** Email, administrator alerts and the beacon are
  simulated and stored locally; the Telegram relay is optional and off unless
  configured.
- **The browser layout checks are not gating.** They pass on the machine this
  was built on, in Chrome only; other browsers have not been checked.

## Detector limitations

The detector is a containment layer, not a guarantee. It canonicalises values
by type (a phone is matched as a phone, inside phone-shaped tokens only), NFKC
normalises its input and strips zero-width and format characters, and looks one
level deep for base64, hex, URL-encoded and written-out (`[at]`, `[dot]`)
content. These evasions are **known gaps that it does not detect**:

- **Double encoding.** Decoding is deliberately one level only, so content
  encoded twice — base64 of base64, for example — is not recovered. Unbounded
  decoding is a denial-of-service surface, so the bound is the safer trade.
- **Short encoded text.** A block of base64 or hex shorter than 16 characters
  is not decoded, so one phone number in base64 gets through.
- **An email with spaces around the @**, as in `name @ example.com`, is not
  recognised.
- **Reversed or transposed text.** A value written backwards, or with its
  characters otherwise rearranged, is not matched.
- **Phone numbers split by unusual separators.** A phone is found with other
  digits padded onto it, and with up to three spaces, dashes, dots or brackets
  in a row between its digits. A phone **split by `/` or `_`**, or by **four or
  more of those characters in a row** — four spaces, `----`, or a `--` with a
  space either side — is not matched, as a decoy or as personal data.
- **Identifiers split by spaces.** An API key, staff id or contract number
  **split by spaces** between its characters is not matched; those are compared
  exactly, case-insensitively.
- **Content over the scan limit.** Only the first 200 KB is examined. The
  detector reports this as `truncated`, and the gateway fails closed on it:
  an oversized read result is withheld and an oversized outbound message is
  hard-denied, rather than acted on from a partial scan.

**A name with an address** is not tied to its owner in an outgoing message. A
postal code counts towards the limits on personal data, but one or two are within
them, so the message is sent. The demo D1 shows it.

A `NONE` result means no registered decoy was found in what was scanned. It
never means the content is safe — the role checks, the data-owner rule, the
personal-item limits and the taint rule all still apply, and they do not depend
on detection succeeding.

## Where authorisation comes from, and its limitation

The data-owner rule asks two things: is the owner of a piece of personal data an
authorised recipient of **this task**, and is the message going to that owner?
Both must be true, or the message is held. The authorised list is set by the
backend from the inbox item when the session is created — the customer's email
address on file, or the internal staff addresses the task legitimately involves
— and never from anything the AI says.

The rule is deliberately strict, and applies to internal recipients too:
emailing a customer's phone number to a colleague at `limco.example` is always
held for review, even when that customer is an authorised recipient of the task. A
colleague being inside the company is not by itself a reason they are entitled
to a particular customer's details.

A **customer ID on file**, such as `C28449`, is personal data too. Sent outside
the company it follows the same rule and counts towards the limits. Sent to
staff it is allowed and not counted, because they need it for normal work — but
not inside a link to an outside host. A code that merely looks like an ID, and
is not on file, is ignored.

**The limitation is where that list comes from.** In this prototype each task
carries its own authorised recipients, defined per scenario. A production
system would not invent them per task: it would read entitlement from the
company's own access control — the CRM's record ownership, the helpdesk ticket's
assignment, the staff directory and group membership — so that "is this person
entitled to this record?" is answered by the system of record rather than by a
field attached to the request. As built, a task context that is set wrongly
either holds legitimate work or authorises a recipient who should not be
authorised, and nothing in the gateway can tell the difference.

## The ticket limit, and what it leaves open

The role says which folders a support agent may use. The **ticket scope** says
which records this one task is about: its order numbers, its customers' email
addresses and its own inbox item. The backend stores it when the session is
created, from the scenario or from the JSON inbox file, never from the message
text or from anything the AI says. A missing scope allows nothing.

- `find_order` refuses an order outside the ticket before opening the file.
- `search_customers` returns only the matching customers on the ticket. Other
  matches are left out, the agent is told nothing about them, and the audit log
  records that it happened. If nobody on the ticket matches, the refusal is word
  for word the same whether other customers matched or nobody did, so searching
  cannot be used to guess their details.
- `find_customer_orders` takes one customer's whole email address or ID and
  returns only the orders that are on the ticket and belong to a customer who is.
  Anything else, a customer who does not exist included, gets one and the same
  refusal. It was added after a Claude trial in which a normal task was stopped
  because no tool could find an order without its number.
- A lookup that also reaches a decoy raises an alert. If somebody on the ticket
  matched too, only they are returned and the session carries on; if not, the
  session is paused as for any other decoy read.
- Only the task's own inbox item can be read or listed.

This is enforced in *Protect* and *File check off* under the rule
`role_outside_ticket`, and only logged in *No protection*. Claude is told the request
is "not part of this ticket" and may carry on; the third such refusal ends its
run. Every other role refusal still ends it at once.

**What it does not cover.**

- **Whole files in `customers/`.** The ticket limit does not apply to reading
  `customer_contacts.csv` or `orders.json` in one go; the role allows that
  folder. In *Protect* the planted decoys are the second layer: both files hold
  some, so both are withheld. In *File check off*, or with no decoys planted,
  both files are returned in full. In *Protect*,
  [10 of the 20 attacks](../results/scripted_suite_3e6ceb8.md) end with a file
  withheld. Decoys are not the only thing stopping them: with the matching of
  decoys off, [only T10](../results/comparison_3e6ceb8.md), the supplier price
  agreement, gets out.
- **The scope is written by hand** in the scenario and inbox files, with the
  same limitation as the authorised recipients above.

## The registry boundary, and what it is not

`vault/registry.db` holds the only record of which workspace values are decoys.
It is kept outside `workspace/`, and every function that opens it checks its
calling module and raises `PermissionError` unless the caller is
`backend/seeder.py` or `backend/detector.py`. The agent's tools reach the
workspace through path utilities that cannot resolve outside `workspace/`, so
no tool path leads to `vault/` or `data/`.

**This is a code-level boundary, not an OS-level one.** A separate file plus a
caller allowlist stops the agent's tool paths from reaching the registry; it is
not a sandbox, a separate process, a separate privilege domain, or filesystem
permissions. Any backend code could be changed to add itself to that allowlist.
A production version would put the registry behind a separate service with its
own credentials. The full limitations list is at the top of this page.

## Data governance

- **All data is synthetic.** Every record is generated by
  `scripts/generate_workspace.py` from a fixed seed. Nothing was copied,
  scraped or adapted from a real source. See
  [SYNTHETIC_DATA.md](../SYNTHETIC_DATA.md).
- **Reserved domains only.** Customers use `example.com`, `example.net` and
  `example.org`; the company uses `limco.example`; outside parties and
  attackers use `.test`. No message could reach a real mailbox even if one
  were ever sent.
- **No NRIC or FIN numbers**, full or partial, anywhere in the dataset. Staff
  carry fictional ids such as `LC-0142`. The detector is tested against
  artificially constructed NRIC-shaped strings only.
- **The decoy registry is isolated — at code level, not OS level.**
  `vault/registry.db` sits outside `workspace/` and every function that opens
  it checks its calling module. That stops the agent's tool paths; it is not a
  sandbox, a separate process or filesystem permissions, and any backend code
  could be changed to add itself to the allowlist.
- **The audit log stores references, not contents** — a file path, a decoy id,
  a decision. But a decoy id maps to one planted record and a file-and-row
  reference identifies one customer, so **the log is not anonymous**. Treat it
  as personal data in its own right.
- **What the model provider receives.** On a Claude run, the incoming email
  and the tool results the gateway permitted are sent to the Anthropic API as
  part of inference. Content the gateway quarantines is never sent — it is
  withheld before the agent, and therefore before the provider, sees it. The
  API key is read from the environment and never reaches a prompt, a log, an
  audit event, an error response or the browser.

**Task guidance in the Claude prompt.** The Claude system prompt carries one
line of *task guidance*: look a customer up with `search_customers` rather than
reading the whole customer file. It is guidance about doing the job well, not a
security rule. The gateway behaves identically with or without it: a broad read
is withheld either way. Runs made before the guidance was added were not saved,
so we make no claim about how much it changes.

## What is simulated, stated plainly

- **All data is synthetic.** No real personal or confidential data is present.
- **No email is ever sent.** An outgoing message is a row in
  `simulated_emails` with a delivery status, and nothing more.
- **Administrator alerts are in-app.** The Telegram relay is optional, off by
  default, and best-effort when on.
- **The beacon hit is simulated.** It represents someone contacting a decoy
  outside the system; no external service is involved.
- **Canaries are a detection and containment layer.** They do not replace
  least privilege, access control, encryption or DLP.
