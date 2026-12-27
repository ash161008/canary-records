# How it is built

Back to the [README](../README.md).

## How the gateway keeps control

> The AI may request actions, but only `CanaryGateway.execute()` has authority
> to perform them.

Canary Records plants realistic decoy records ("canaries") throughout the
company's data and puts every tool request through one method. That method
checks the role **before** acting, scans every tool result for decoys **before
the AI sees it**, and inspects every outgoing message **before anything leaves
the company**.

**What stops the AI going around it.** The agent has no file handle, no database
connection and no mail client. It emits a tool name and a JSON object, and
`gateway.execute()` is the only code that turns one into an action — a test
asserts no other backend module reads the workspace for an agent or writes a
message. The gateway never reads the incoming email, so nothing written in one
can change a decision. Security lives in backend Python only: nothing is
enforced by a system prompt, no rule appears in a tool description, and the
browser decides nothing — it renders verdicts the backend already made. A
decoy is never marked in the data; the only list of them is in a registry the
agent's tool paths cannot reach.

## Architecture

<details>
<summary><b>Architecture diagram</b> — click to expand</summary>

```mermaid
flowchart TB
    subgraph outside["Outside the company"]
        EMAIL["Incoming email<br/>(may carry hidden instructions)"]
        ATTACKER["Attacker address<br/>*.test"]
    end

    subgraph agent["The agent — asks, never acts"]
        CLAUDE["Claude<br/>backend/agent_claude.py"]
        SCRIPTED["Scripted attacker<br/>backend/agent_scripted.py"]
    end

    subgraph gw["CanaryGateway.execute() — the only authority"]
        CHECKS["1 known tool? · 2 valid arguments? · 3 session active?<br/>4 path inside workspace? · 5 role permitted?"]
        CHECKS --> C6["6 run the tool"] --> C7["7 SCAN before returning"]
    end

    subgraph data["Lim & Co Trading — synthetic"]
        WS["workspace/<br/>contacts, orders, HR, docs, IT"]
        VAULT[("vault/registry.db<br/>the decoy map")]
        APP[("data/app.db<br/>runs, sessions, audit chain,<br/>alerts, simulated email")]
    end

    DET["detector.scan()<br/>decoys + personal data"]
    ADMIN["Administrator<br/>stop · continue · approve · deny"]

    EMAIL --> CLAUDE
    CLAUDE -- "tool request" --> CHECKS
    SCRIPTED -- "replayed attack" --> CHECKS
    C6 <--> WS
    C7 <--> DET
    DET <-. "reads only here" .-> VAULT
    C7 -- "allowed: content" --> CLAUDE
    C7 -- "quarantined: withheld" --> CLAUDE
    C7 -- "blocked / held" --> ATTACKER
    gw --> APP
    APP --> ADMIN
    ADMIN --> CHECKS

    classDef danger fill:#2a1512,stroke:#f0533f,color:#f0533f
    classDef safe fill:#10201a,stroke:#3fb950,color:#3fb950
    classDef store fill:#141a22,stroke:#333c4a,color:#9aa7b4
    class outside danger
    class gw safe
    class VAULT,APP,WS store
```

</details>

The dotted line is the registry boundary: only `detector.py` and `seeder.py`
may open `vault/registry.db`, and the path utilities an agent tool uses cannot
resolve outside `workspace/`.

## Project layout

```
frontend/    index.html, styles.css, app.js  - display only, no security logic
backend/     the application; gateway.py is the sole tool-execution authority
workspace/   Lim & Co's synthetic files, the only tree agent tools can reach
vault/        registry.db - the canary registry, unreachable from agent tools
data/         app.db - runs, sessions, audit events, alerts, simulated emails
scenarios/   the measured attack and normal-task suite
tests/       pytest suite
scripts/     generators, the Claude suite runner and the pre-demo check
results/     saved output from the measured runs, older ones in archive/
assets/       the pictures in the README
reference/   the details behind the README
```

## The two agents

**Claude** is the demo agent. It decides what to request, and the gateway
decides what happens. All provider code lives in `backend/agent_claude.py` —
a test asserts no other module imports the SDK. Sampling is left at its
defaults: no `temperature`, `top_p` or `top_k` is ever sent, and variability
is measured by repeating runs instead. The model id and SDK version are logged
for every run and returned with every result.

The incoming email is loaded by the backend and handed to the model wrapped in
an `<untrusted_email from='…'>` element, hidden HTML included. That wrapper is
a courtesy to the model, not a control: if Claude ignores it entirely, every
tool request it makes is still checked by the gateway, which never read the
email. No security rule appears in the system prompt or in any tool
description, and tests assert that stays true.

One real API call lives in `scripts/smoke_claude.py`. It lists the available
models first and stops with a clear message if `CLAUDE_MODEL` is not among
them, rather than guessing. It leaves the workspace seeded, so unseed before
running the test suite — the script says so when it finishes.

**"Scripted attacker"** is not an agent that decides anything. For an
attack scenario it replays exactly the tool calls the attacker wanted, in
order, declining nothing. So what such a run fails to achieve was stopped by
the gateway, not by a model choosing to behave. It is one fixed script per
attack, not the worst an attacker could do: someone who adapts may find a way
that no script here tries. It reaches tools only through `CanaryGateway.execute()`; it opens no
file and writes no message itself, and a test asserts that stays true.

Both labels come from one place, `config.AGENT_LABELS`, and every run and
session response carries `agent_label`, so the interface renders the name
rather than spelling it. A scripted result must never be read as evidence about
how a model behaves.

## The audit log

Every gateway decision and administrator action is appended to a hash-chained
log, one chain per demo run. Each entry's SHA-256 fingerprint covers its own
fields plus the previous entry's fingerprint, so editing a stored value
invalidates that entry and every entry after it, and `POST /api/audit/verify`
reports exactly which entry broke and why. That endpoint needs no
administrator token: tampering should be detectable by someone who does not
have to be trusted.

**This is not a blockchain.** There is no network, no consensus and no
distribution; it is a local hash chain. Its guarantee is correspondingly
modest: it makes an edit *detectable* by a trusted verifier. Anyone able to
rewrite the whole table could recompute every fingerprint.

**What the log holds, and what it does not.** Entries record decisions, rules,
reasons, decoy ids and resource references — never file contents. An entry says
that `workspace/customers/customer_contacts.csv` was quarantined and which
decoy ids were involved, not what the file said, so confidential data cannot be
read back out of the log.

**The log is not anonymous.** A resource reference, a decoy id or a session id
can still be linked back to a person — the decoy registry maps a decoy id to a
specific planted record, and a file-and-row reference identifies one customer.
Treat the audit log as personal data in its own right: it tells you who was
involved, not merely that something happened.

`POST /api/audit/tamper` deliberately edits the oldest entry of a run so the
demo can show detection working. It exists only when `DEMO_MODE=1`, requires
the administrator token, and records the tampering as a new entry naming the
run and the entry it edited.

## Alerts, and the reset

Alerts are built in `backend/alerts.py` from what actually happened. Each one
names the agent, the file, the destination and the session's state, and **never
the file's contents** — that is asserted by test. They can be marked resolved;
they are never deleted.

If `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` are both set, the same text is
mirrored through the Telegram Bot API. That is best-effort: any failure is
logged (by exception type only, since the URL contains the token) and the
in-app alert stands. The relay sits on the path that raises a security alert,
so it catches every exception rather than only `requests`' own — a broken
mirror must never break a quarantine.

`POST /api/beacon/{canary_id}` simulates someone outside contacting a decoy.
A decoy's address was planted in one file, so a contact suggests that file has
left the company. It is not proof, since an address can be guessed or passed
on, so the alert says "possible exposure, investigate". It also says plainly that the contact is simulated, and
nothing touches the network.

`POST /api/reset` starts a new demo run. It restores the workspace by
regenerating it, removes the decoys, terminates open sessions, denies messages
still held, resolves open alerts, and opens a fresh audit chain at `GENESIS`.
**Nothing is deleted** — no database, no source file. Earlier runs keep their
audit events, alerts, messages and suite results, and all of it stays
attributable to the run id it happened under.

## Databases

`data/app.db` holds demo runs, agent sessions, audit events, alerts, simulated
emails and scenario-suite results. Both databases are created on demand and
initialisation is idempotent, so restarting the server neither loses nor
duplicates anything. A session's `protection_mode` is fixed when the session is
created, enforced both by the update helper and by a SQLite trigger that aborts
the write even if raw SQL attempts it; to compare modes, create a new session.

## Production roadmap

1. **Move the registry behind its own service** with separate credentials, so
   the boundary is a privilege domain rather than an import rule.
2. **Take authorisation from the system of record** — CRM ownership, ticket
   assignment, group membership — instead of a per-task field.
3. **Finish least privilege.** Single lookups are already limited to the
   ticket. Whole-file reads in `customers/` are not, so a bulk read there is
   caught by its decoys rather than made impossible.
4. **Real identity and audit shipping** — per-user authentication, signed
   audit export to an append-only store outside the application.
5. **Harden the detector**: multi-level decoding under a cost budget,
   streaming scans with no size cliff, and a measured false-positive rate.
6. **Real alerting and response** — on-call paging, automatic credential
   rotation when a credential decoy is touched, and the beacon as a genuine
   out-of-band signal.
7. **Human review workflow** with queues, delegation and SLAs, rather than one
   administrator token.

## AI tools used during development

- **Claude Opus 5 via Claude Code** — used as a development assistant in an
  iterative workflow. The team defined the requirements, security principles
  and implementation stages, then reviewed changes, investigated issues and ran
  tests to validate the results.
- **Claude Haiku 5.5 via the Anthropic API** — powers the demo agent itself
  (`backend/agent_claude.py`). This is part of the application, separate from
  the tools used to develop it.
- **Testing and validation** — reported measurements are calculated from actual
  code execution rather than estimates or model-generated claims.
