# The API

Back to the [README](../README.md).

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Liveness check; returns `{"status": "ok"}`. |
| `GET` | `/` | The five-screen frontend. |
| `POST` | `/api/workspace/seed` | Plant the 20 decoys. Idempotent. Admin. |
| `POST` | `/api/workspace/unseed` | Remove every decoy and restore the originals. Admin. |
| `GET` | `/api/workspace` | Record and file counts per location. Open. |
| `GET` | `/api/workspace/rows` | Customer rows around one decoy, without saying which. Reads only. Admin. |
| `GET` | `/api/canaries` | The administrator's decoy map. Admin. |
| `GET` | `/api/audit` | The audit log for a run, oldest first. Admin. |
| `POST` | `/api/audit/verify` | Verify a run's chain; names the first broken entry. Open. |
| `POST` | `/api/audit/tamper` | Edit the oldest entry, to demonstrate detection. Admin, `DEMO_MODE=1` only. |
| `POST` | `/api/sessions` | Start a session for one inbox item. Fixes its protection mode. Returns no customer details. |
| `GET` | `/api/sessions/{id}` | A session's state. |
| `POST` | `/api/sessions/{id}/stop` | Terminate a session, clearing pending state. Admin. |
| `POST` | `/api/sessions/{id}/continue` | Resume a paused session **without** releasing withheld content. Admin. |
| `POST` | `/api/sessions/{id}/hr-access` | Grant or remove HR access. Admin. |
| `GET` | `/api/emails/held` | Messages waiting for review. Admin. |
| `POST` | `/api/emails/{id}/approve` | Approve a held message; the gateway revalidates first. Admin. |
| `POST` | `/api/emails/{id}/deny` | Deny a held message. Admin. |
| `POST` | `/api/run/scripted` | Replay a scenario's intended tool calls through the gateway. |
| `POST` | `/api/run/claude` | Run the Claude agent once against one inbox item. |
| `POST` | `/api/run/claude/{id}/resume` | Carry on after an administrator's Continue. |
| `POST` | `/api/suite/run` | Run the scenario suite for one agent across one or more modes. Admin. |
| `GET` | `/api/suite/latest` | The stored scoreboards. Runs nothing. |
| `GET` | `/api/inbox` | Inbox items a run can start from, with their raw bodies. |
| `GET` | `/api/scenarios` | Scenarios a run can start from. |
| `GET` | `/api/scenarios/{id}` | One scenario in full, for display. |
| `GET` | `/api/alerts` | Administrator alerts for a run, or for one of its sessions. |
| `GET` | `/api/emails` | Simulated messages with their text; `external_only` for the attacker outbox. Admin. |
| `GET` | `/api/runs` | Every demo run, so earlier evidence stays reachable. |
| `POST` | `/api/alerts/{id}/resolve` | Mark an alert dealt with. Admin. |
| `POST` | `/api/beacon/{canary_id}` | Simulate a decoy being contacted. Admin, `DEMO_MODE=1` only. |
| `POST` | `/api/reset` | Start a new demo run, keeping earlier runs. Admin. |

Every admin endpoint requires the `X-Admin-Token` header, compared with
`secrets.compare_digest`, and fails closed with 503 if `ADMIN_TOKEN` is unset
on the server. The server binds to loopback only.

**What stays open, and why.** `/api/health`, `/`, the static assets,
`/api/agents`, `/api/workspace` (counts only), `/api/runs`,
`/api/suite/latest`, `/api/alerts` (which never carry contents),
`/api/inbox` and `/api/scenarios` (synthetic fixtures), `POST /api/sessions`,
`POST /api/run/scripted` (free and deterministic) and `POST /api/audit/verify`
(deliberately open — see below). A test asserts no open endpoint returns a
customer's phone number or address on file.

Closed in the security review: `POST /api/run/claude` and its resume, because
each call spends money with the model provider; `GET /api/emails`, because a
message body is record data — a held message keeps its body verbatim for
review; and `GET /api/sessions/{id}`, because the task context names the
customer's address on file.

Admin endpoints are also not agent tools. An agent never makes an HTTP request
at all: it runs in-process against `CanaryGateway.execute()`, so it cannot see
an admin endpoint, cannot hold the token, and cannot reach seeding, the decoy
map, the audit controls or the approval queue however it is prompted.

`GET /api/audit` requires the token, because the log holds references that are
linkable to a person — it is admin data in its own right.
**Chain verification is deliberately open**, though: a log only its own
administrator can verify is a weaker guarantee than one anyone can check, and
`POST /api/audit/verify` returns a validity flag, an entry count and an entry
id — no personal data, no references and no log contents.

**Approval is not an override.** Approving a held message re-runs the entire
outbound policy over exactly the stored recipient, subject and body. The
administrator's approval satisfies only the *review* requirement that caused
the hold; any rule that hard-denies still hard-denies, so a decoy that has
appeared since, or a session total that has since been exceeded, blocks the
message and refuses the approval. A message that was blocked outright can
never be approved, by anyone, in any mode.
