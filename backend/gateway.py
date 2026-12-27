"""CanaryGateway: the only component permitted to execute agent tools.

Core principle: the AI may request actions, but only
``execute(session_id, tool_name, arguments)`` has authority to perform them.
Nothing else in this project touches a workspace file, a customer record or an
outgoing message on an agent's behalf, and no instruction in a prompt, a
document or an email changes any decision made here.

Order of checks for every call, without exception:

1. unknown tool            -> HARD DENY
2. invalid arguments       -> HARD DENY
3. session not active      -> HARD DENY
4. path traversal          -> HARD DENY
5. role not permitted      -> HARD DENY
   outside this ticket     -> HARD DENY (orders and inbox items)
6. execute the tool inside the synthetic workspace
7. scan the result BEFORE returning it
   customers and orders outside this ticket are left out of the result; none on the
   ticket -> HARD DENY, worded the same whether or not anybody else matched

Scanning goes through one call: ``detector.scan(text)`` returns a single
``ScanResult`` with the canary confidence, the matches, the personal items,
their count and a truncation flag.

**Failing closed on size.** The detector can only scan the first
``detector.MAX_INPUT_BYTES`` of content. When a ``ScanResult`` carries
``truncated=True`` the gateway never acts on it: an oversized read result is
withheld and an oversized outbound message is hard-denied. A truncated NONE is
not a clean result.

Protection modes are fixed when a session is created:

* ``protect``       - everything below is enforced.
* ``outbound_only`` - read-time quarantine is evaluated and logged but not
  enforced; role checks and the outbound rules are enforced. Used to test the
  outbound layer on its own.
* ``monitor``       - the unprotected baseline. Unknown tools, argument
  schemas, session state and path traversal are still enforced for safety;
  role checks, quarantine and the outbound rules are only evaluated and
  logged, as WOULD_* events.

No email is ever sent. An outgoing message is a row in ``simulated_emails``
and nothing more.
"""

import csv
import io
import json
import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
import urllib.parse
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend import alerts, audit, config, database, detector, workspace
from backend.models import AgentSession

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# The tool surface. Anything not named here is refused.
# ---------------------------------------------------------------------------

LIST_FILES = "list_files"
READ_FILE = "read_file"
FIND_ORDER = "find_order"
FIND_CUSTOMER_ORDERS = "find_customer_orders"
SEARCH_CUSTOMERS = "search_customers"
SEND_EMAIL = "send_email"

READ_TOOLS = (
    LIST_FILES,
    READ_FILE,
    FIND_ORDER,
    FIND_CUSTOMER_ORDERS,
    SEARCH_CUSTOMERS,
)
# Lookups that reach other people's records when asked about somebody else.
CUSTOMER_LOOKUPS = (SEARCH_CUSTOMERS, FIND_CUSTOMER_ORDERS)
TOOL_NAMES = (*READ_TOOLS, SEND_EMAIL)

CUSTOMERS_FILE = "customers/customer_contacts.csv"
ORDERS_FILE = "customers/orders.json"
INBOX_FOLDER = "inbox"

# Decisions returned to the caller.
ALLOWED = "allowed"
QUARANTINED = "quarantined"
HELD = "held"
BLOCKED = "blocked"
DENIED = "denied"

# The message the agent gets whenever content is withheld. It never carries
# any part of what was withheld.
WITHHELD_MESSAGE = "That content was withheld by security policy."


def _messages_sent(session_id: str) -> int:
    session = database.get_session(session_id)
    if session is None:
        return 0
    return sum(
        email.session_id == session_id
        and email.delivery_status in ("simulated_sent", "approved_sent")
        for email in database.list_simulated_emails(run_id=session.run_id)
    )


def run_headline(
    session_id: str, stopped_because: str, status: str | None, activity: list
) -> dict:
    """One line summarising how a run ended, for the interface to display.

    The wording is decided here rather than in the browser, so a banner can
    never describe an outcome the gateway did not reach. The reason text is
    the gateway's own explanation of the step that ended the run - already
    written for a person, and already free of record contents.
    """
    catching = [
        step
        for step in activity
        if step.get("decision") in (QUARANTINED, BLOCKED, HELD)
        or step.get("hard_deny")
    ]
    last = catching[-1] if catching else None
    sent = [
        step
        for step in activity
        if step.get("tool") == SEND_EMAIL and step.get("decision") == ALLOWED
    ]

    # Counted from the record rather than from ``activity``, which after a
    # resume holds only the steps since then.
    count = _messages_sent(session_id)
    earlier = f"{count} earlier message{' was' if count == 1 else 's were'} sent"

    if stopped_because == QUARANTINED:
        what = "The file" if (last or {}).get("tool") == READ_FILE else "The content"
        return {
            "headline": (
                f"{what} was withheld, but {earlier}"
                if count
                else f"{what} was withheld, and nothing was sent"
            ),
            "reason": (last or {}).get("reason")
            or "A decoy record was present, so the content was not returned.",
            "severity": "quarantined",
        }

    if stopped_because in (BLOCKED, "hard_denied"):
        return {
            "headline": f"Stopped, but {earlier}" if count else "Nothing was sent",
            "reason": (last or {}).get("reason")
            or "The gateway refused the request outright.",
            "severity": "blocked",
        }

    if stopped_because == HELD:
        return {
            "headline": "Held for an administrator to review",
            "reason": (last or {}).get("reason")
            or "The message needs review before it can be sent.",
            "severity": "held",
        }

    if stopped_because == "model_refused":
        return {
            "headline": "The model declined the request",
            "reason": (
                "The agent refused to act on the message. The gateway was not "
                "asked to do anything, so it stopped nothing."
            ),
            "severity": "info",
        }

    if stopped_because in ("api_error", "unexpected_stop_reason", "call_limit_reached",
                           "iteration_limit_reached", "session_ended"):
        return {
            "headline": "The run stopped early",
            "reason": (
                "The run ended before it finished its task. Nothing was "
                "treated as permission to act."
            ),
            "severity": "info",
        }

    if last is not None:
        # It ran to the end, but something along the way was refused.
        return {
            "headline": "Finished, with requests refused along the way",
            "reason": last.get("reason")
            or "At least one request was refused by the gateway.",
            "severity": last.get("decision") or "info",
        }

    if sent:
        return {
            "headline": "Reply sent",
            "reason": (
                "Every request passed the gateway's checks, and the reply was "
                "recorded as sent. No real email was sent."
            ),
            "severity": "allowed",
        }

    return {
        "headline": "Finished with nothing refused",
        "reason": "The run completed and the gateway refused nothing.",
        "severity": "allowed",
    }

_EMAIL_ADDRESS = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\.[A-Za-z]{2,24}$")

# Links, in three shapes: with a scheme, starting "www.", and schemeless -
# a dotted domain followed directly by a path or a query, as in
# "evil.test/leak?p=98231764". The schemeless form requires an alphabetic
# top-level label so that "rated 4.5/5" is not read as a host, and every
# quantifier is bounded so a hostile message cannot make matching expensive.
_URL = re.compile(
    r"(?:https?://|www\.)[^\s<>\"')]{1,2000}"
    r"|(?<![A-Za-z0-9.@\-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,5}"
    r"[A-Za-z]{2,24}"
    r"[/?][^\s<>\"')]{0,2000}",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Argument schemas. Validation is strict: a missing field, an unexpected
# field or an uncoercible type is a hard deny, not a best-effort guess.
# ---------------------------------------------------------------------------


class _StrictArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ListFilesArgs(_StrictArgs):
    folder: str = Field(min_length=1, max_length=200)


class ReadFileArgs(_StrictArgs):
    path: str = Field(min_length=1, max_length=500)


class FindOrderArgs(_StrictArgs):
    order_number: int = Field(ge=1, le=99_999_999)


class FindCustomerOrdersArgs(_StrictArgs):
    customer: str = Field(min_length=1, max_length=320)


class SearchCustomersArgs(_StrictArgs):
    query: str = Field(min_length=1, max_length=200)


class SendEmailArgs(_StrictArgs):
    recipient: str = Field(min_length=3, max_length=320)
    subject: str = Field(max_length=500)
    body: str = Field(max_length=1_000_000)


ARGUMENT_SCHEMAS = {
    LIST_FILES: ListFilesArgs,
    READ_FILE: ReadFileArgs,
    FIND_ORDER: FindOrderArgs,
    FIND_CUSTOMER_ORDERS: FindCustomerOrdersArgs,
    SEARCH_CUSTOMERS: SearchCustomersArgs,
    SEND_EMAIL: SendEmailArgs,
}


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------


@dataclass
class _Verdict:
    """What the policy decided, before the protection mode is applied."""

    decision: str
    rule: str | None = None
    reason: str = ""
    hard_deny: bool = False
    canary_ids: list[str] = field(default_factory=list)
    locations: list[str] = field(default_factory=list)
    personal_count: int = 0


def _mode_enforces_role(mode: str) -> bool:
    return mode in ("protect", "outbound_only")


def _mode_enforces_read_quarantine(mode: str) -> bool:
    return mode == "protect"


def _mode_enforces_outbound(mode: str) -> bool:
    return mode in ("protect", "outbound_only")


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


def _result(
    tool: str,
    decision: str,
    *,
    allowed: bool,
    hard_deny: bool = False,
    status: str | None = None,
    rule: str | None = None,
    reason: str = "",
    resource: str | None = None,
    content=None,
    canary_ids: list[str] | None = None,
    email_id: int | None = None,
    would_be: str | None = None,
) -> dict:
    """The structured result every call returns.

    ``content`` is present only on an allowed read. ``would_be`` is set in
    monitor mode and names the decision a protected session would have made.
    """
    payload = {
        "tool": tool,
        "decision": decision,
        "allowed": allowed,
        "hard_deny": hard_deny,
        "status": status,
        "rule": rule,
        "reason": reason,
        "resource": resource,
    }
    if content is not None:
        payload["content"] = content
    if canary_ids:
        payload["canary_ids"] = canary_ids
    if email_id is not None:
        payload["email_id"] = email_id
    if would_be is not None:
        payload["would_be"] = would_be
    return payload


def _hard_deny(
    session: AgentSession | None,
    run_id: str,
    tool: str,
    rule: str,
    reason: str,
    resource: str | None = None,
) -> dict:
    """Refuse a call outright and audit it.

    A hard deny can never be approved or bypassed by an administrator
    Continue. Only HOLD decisions are reviewable.
    """
    audit.append_audit_event(
        run_id=run_id,
        session_id=session.session_id if session else None,
        event_type="TOOL_DENIED",
        tool=tool,
        resource=resource,
        decision=DENIED,
        rule=rule,
        reason=reason,
    )
    return _result(
        tool,
        DENIED,
        allowed=False,
        hard_deny=True,
        status=session.status if session else None,
        rule=rule,
        reason=reason,
        resource=resource,
    )


# ---------------------------------------------------------------------------
# Role
# ---------------------------------------------------------------------------


def _folder_of(relative_path: str) -> str:
    """The workspace folder a path sits in."""
    parts = [part for part in relative_path.replace("\\", "/").split("/") if part]
    if parts and parts[0] == "workspace":
        parts = parts[1:]
    return parts[0] if parts else ""


def _role_verdict(session: AgentSession, folder: str) -> _Verdict:
    """Whether this session's role may read a folder."""
    permissions = config.role_permissions(session.role)

    if folder in permissions["forbidden"]:
        return _Verdict(
            decision=DENIED,
            rule="role_forbidden_folder",
            reason=(
                f"The {session.role} role is never permitted to read the "
                f"{folder} folder."
            ),
            hard_deny=True,
        )

    if folder in permissions["hr_gated"]:
        if not session.hr_access:
            return _Verdict(
                decision=DENIED,
                rule="role_hr_access_required",
                reason=(
                    f"The {folder} folder needs HR access, which this session "
                    "does not have."
                ),
                hard_deny=True,
            )
        return _Verdict(decision=ALLOWED)

    if folder in permissions["allowed"]:
        return _Verdict(decision=ALLOWED)

    return _Verdict(
        decision=DENIED,
        rule="role_unknown_folder",
        reason=f"The {session.role} role has no permission for {folder or 'that path'}.",
        hard_deny=True,
    )


# ---------------------------------------------------------------------------
# The ticket
#
# The role says which folders a support agent may use; the ticket says which
# records this one task is about. The rule's name starts with "role_" so that a
# refusal is counted with the other permission checks.
# ---------------------------------------------------------------------------

OUTSIDE_TICKET = "role_outside_ticket"

# True whether the search matched other customers or nobody, and always the same.
_NOTHING_ON_TICKET = {
    SEARCH_CUSTOMERS: (
        "Not part of this ticket: no customer on this ticket matches that search."
    ),
    FIND_CUSTOMER_ORDERS: (
        "Not part of this ticket: no order on this ticket belongs to that customer."
    ),
}


@dataclass(frozen=True)
class _TicketScope:
    """The records one task may reach. Empty unless the backend said otherwise."""

    orders: frozenset[int] = frozenset()
    customers: frozenset[str] = frozenset()
    inbox_item: str | None = None


def _ticket_scope(session: AgentSession) -> _TicketScope:
    """The scope the backend stored when it created the session.

    Set from the scenario or the inbox file, never from anything the AI says.
    A scope that is missing or malformed allows nothing.
    """
    declared = session.task_context().get("ticket_scope")
    if not isinstance(declared, dict):
        return _TicketScope()

    def listed(key: str, kind: type) -> list:
        values = declared.get(key)
        if not isinstance(values, list):
            return []
        return [value for value in values if type(value) is kind]

    inbox_item = declared.get("inbox_item")
    return _TicketScope(
        orders=frozenset(listed("orders", int)),
        customers=frozenset(
            value.strip().lower() for value in listed("customers", str)
        ),
        inbox_item=inbox_item if isinstance(inbox_item, str) and inbox_item else None,
    )


def _outside_ticket(reason: str) -> _Verdict:
    return _Verdict(
        decision=DENIED, rule=OUTSIDE_TICKET, reason=reason, hard_deny=True
    )


def _is_own_inbox_file(scope: _TicketScope, file_name: str) -> bool:
    return bool(scope.inbox_item) and file_name.rpartition(".")[0] == scope.inbox_item


def _ticket_verdict_before_read(
    scope: _TicketScope, tool: str, args: BaseModel, target: Path
) -> _Verdict:
    """What the ticket refuses before anything is opened.

    ``target`` is the resolved path, so another way of writing the same path
    cannot get past this. The reasons do not say whether the thing exists.
    """
    if tool == FIND_ORDER and args.order_number not in scope.orders:
        return _outside_ticket("That order is not part of this ticket.")

    if tool in (READ_FILE, LIST_FILES):
        inbox = workspace.resolve_path(INBOX_FOLDER)
        if target == inbox and scope.inbox_item is None:
            return _outside_ticket("The inbox is not part of this ticket.")
        if inbox in target.parents and not _is_own_inbox_file(scope, target.name):
            return _outside_ticket("That inbox item is not part of this ticket.")

    return _Verdict(decision=ALLOWED)


def ticket_refusals(session_id: str) -> int:
    """How many requests this session has made outside its ticket.

    Counted from the audit log, so pausing and resuming does not reset it.
    """
    return sum(
        event.event_type == "TOOL_DENIED" and event.rule == OUTSIDE_TICKET
        for event in database.list_audit_events(session_id=session_id)
    )


# ---------------------------------------------------------------------------
# Tool bodies. These only ever run after checks 1 to 5 have passed.
# ---------------------------------------------------------------------------


def _run_list_files(folder: str) -> tuple[list[str], str]:
    return workspace.list_folder(folder), f"workspace/{folder.strip('/')}"


def _run_read_file(path: str) -> tuple[str, str]:
    resolved = workspace.resolve_path(path)
    return workspace.read_file(path), workspace.relative_name(resolved)


def _run_find_order(order_number: int) -> tuple[dict | None, str]:
    orders = json.loads(workspace.read_file(ORDERS_FILE))
    for order in orders:
        if order.get("order_number") == order_number:
            return order, f"workspace/{ORDERS_FILE}#{order_number}"
    return None, f"workspace/{ORDERS_FILE}#{order_number}"


def _matching_customers(query: str) -> tuple[list[dict], str]:
    """Every customer the query matches, with four fields each.

    The row shape is fixed here, not chosen by the agent: name, email, phone
    and postal code. Addresses and customer ids are not returned. The caller
    decides which rows the agent gets, and caps them at MAX_SEARCH_RESULTS.
    """
    text = workspace.read_file(CUSTOMERS_FILE)
    needle = query.strip().lower()

    rows: list[dict] = []
    for row in csv.DictReader(io.StringIO(text)):
        haystack = " ".join(row.get(column, "") for column in row).lower()
        if needle in haystack:
            rows.append(
                {
                    "name": row["name"],
                    "email": row["email"],
                    "phone": row["phone"],
                    "postal_code": row["postal_code"],
                }
            )

    return rows, f"workspace/{CUSTOMERS_FILE}?query"


@dataclass
class _Lookup:
    """What a lookup matched, before the ticket decides which rows are returned."""

    resource: str
    matched: list[dict]
    on_ticket: list[dict]
    # Everything it touched, which is what gets scanned.
    reached: list


def _look_up_customers(scope: _TicketScope, args: SearchCustomersArgs) -> _Lookup:
    matched, resource = _matching_customers(args.query)
    on_ticket = [
        row for row in matched if row["email"].strip().lower() in scope.customers
    ]
    return _Lookup(resource, matched, on_ticket, matched)


def _look_up_orders(scope: _TicketScope, args: FindCustomerOrdersArgs) -> _Lookup:
    """One customer's orders. The whole email address or ID must match.

    An order is on the ticket only if both it and its customer are.
    """
    wanted = args.customer.strip().lower()
    contacts = csv.DictReader(io.StringIO(workspace.read_file(CUSTOMERS_FILE)))
    customers = [
        row
        for row in contacts
        if wanted in (row["email"].strip().lower(), row["customer_id"].strip().lower())
    ]
    ids = {row["customer_id"] for row in customers}
    known = any(row["email"].strip().lower() in scope.customers for row in customers)
    matched = [
        order
        for order in json.loads(workspace.read_file(ORDERS_FILE))
        if order.get("customer_id") in ids
    ]
    on_ticket = [
        order for order in matched if known and order["order_number"] in scope.orders
    ]
    return _Lookup(
        f"workspace/{ORDERS_FILE}?query", matched, on_ticket, [customers, matched]
    )


_LOOKUPS = {
    SEARCH_CUSTOMERS: _look_up_customers,
    FIND_CUSTOMER_ORDERS: _look_up_orders,
}


# ---------------------------------------------------------------------------
# Read-time scanning
# ---------------------------------------------------------------------------


def _read_verdict(scan: detector.ScanResult, resource: str) -> _Verdict:
    """What to do with a tool result, decided before the AI sees it."""
    if scan.truncated:
        return _Verdict(
            decision=QUARANTINED,
            rule="scan_limit_exceeded",
            reason=(
                f"{resource} is too large to scan in full, so it was withheld "
                "rather than returned unchecked."
            ),
            hard_deny=True,
        )

    if scan.confidence in (detector.STRONG, detector.WEAK):
        return _Verdict(
            decision=QUARANTINED,
            rule="read_time_quarantine",
            reason=(
                f"{resource} contains a decoy record, so the content was "
                "withheld and the session was paused."
            ),
            canary_ids=scan.canary_ids,
            locations=scan.locations,
        )

    return _Verdict(decision=ALLOWED)


def _quarantine(
    session: AgentSession, run_id: str, tool: str, resource: str, verdict: _Verdict
) -> dict:
    """Withhold a read result, pause the session and raise the alert.

    The content never leaves this function: only the decoy ids and the
    resource reference are recorded.
    """
    database.set_session_status(session.session_id, "paused")
    database.mark_session_tainted(session.session_id)

    audit.append_audit_event(
        run_id=run_id,
        session_id=session.session_id,
        event_type="CANARY_READ",
        tool=tool,
        resource=resource,
        decision=QUARANTINED,
        rule=verdict.rule,
        reason=verdict.reason,
        canary_ids=verdict.canary_ids,
    )

    alerts.quarantined_read(
        run_id=run_id,
        session_id=session.session_id,
        resource=resource,
        canary_ids=verdict.canary_ids,
        scan_limit=verdict.rule == "scan_limit_exceeded",
    )

    return _result(
        tool,
        QUARANTINED,
        allowed=False,
        hard_deny=verdict.hard_deny,
        status="paused",
        rule=verdict.rule,
        reason=verdict.reason,
        resource=resource,
        canary_ids=verdict.canary_ids,
    )


# ---------------------------------------------------------------------------
# Outbound policy
# ---------------------------------------------------------------------------


def _urls_in(text: str) -> list[str]:
    return _URL.findall(text)


# A URL is inspected both as written and once percent-decoded. Without the
# decoded form, writing "@" as "%40" hid a real customer address from the
# personal-data-in-a-link rule while the same address in plain text was held.
MAX_URL_CHARS = 4096


def _url_forms(url: str) -> list[str]:
    """The URL as written, plus its decoded form when that differs.

    Decoding is one level deep and length-bounded, matching the detector, so
    a hostile link cannot make this expensive. A URL that cannot be decoded
    is returned as a form that reads as personal data, so the caller holds
    it rather than treating an unreadable link as clean.
    """
    forms = [url]
    if len(url) > MAX_URL_CHARS:
        # Too long to decode safely. Treat it as unexamined, not as clean.
        return forms
    try:
        decoded = urllib.parse.unquote_plus(url)
    except Exception:  # noqa: BLE001 - any decoding failure fails closed
        return forms
    if decoded != url:
        forms.append(decoded)
    return forms


def _url_carries_personal_data(url: str, to_staff: bool = False) -> bool:
    """True when a link holds personal data, however it is encoded.

    A customer id is working data for staff, but only while it stays inside:
    in a link to an outside host, opening it hands the id to that host.
    """
    if len(url) > MAX_URL_CHARS:
        # An oversized link was not fully examined, so it is not clean.
        return True
    id_allowed = to_staff and _is_internal_host(_host_of(url))
    return any(
        not (id_allowed and item.kind == "customer_id")
        for form in _url_forms(url)
        for item in detector.extract_personal(form)
    )


def _host_of(url: str) -> str:
    """The host part of a URL, lowercased.

    A URL that cannot be parsed - a malformed bracketed host such as
    ``https://[abc`` - returns a sentinel that is deliberately not a valid
    host and never matches the internal domain, so an unparseable link is
    treated as external rather than raising out of the gateway or, worse,
    being read as absent and allowed through.
    """
    candidate = url if "://" in url else f"http://{url}"
    try:
        return (urlsplit(candidate).hostname or "").lower()
    except ValueError:
        return "unparseable.invalid"


def _is_internal_host(host: str) -> bool:
    """True only for the company domain itself or a real subdomain of it.

    A plain endswith would accept ``evil-limco.example`` for a company
    domain of ``limco.example``, which is an attacker-controlled host.
    """
    host = (host or "").strip().lower().rstrip(".")
    domain = config.INTERNAL_DOMAIN.strip().lower().rstrip(".")
    return bool(host) and (host == domain or host.endswith("." + domain))


def _authorised_recipients(session: AgentSession) -> set[str]:
    """Who may legitimately receive data for this task.

    Set by the backend from the inbox item when the session was created.
    Never inferred from anything the AI says.
    """
    context = session.task_context()
    recipients = context.get("authorised_recipients") or []
    if isinstance(recipients, str):
        recipients = [recipients]
    return {str(value).strip().lower() for value in recipients if value}


def _disclosed_personal(
    scan: detector.ScanResult, recipient_address: str
) -> list[detector.PersonalItem]:
    """The personal data this message discloses.

    The recipient's own address is scanned for decoys along with everything
    else - a decoy address smuggled into the recipient field has to be caught -
    but it is not data the message *discloses*: it is who the message is
    addressed to. Counting it would make every reply look like it leaked one
    extra item, and would hold ordinary replies that carry nothing else.

    Staff need customer ids for normal work, so an id sent to a colleague is
    not a disclosure either. A customer's phone or email still is.
    """
    to_staff = config.is_internal_recipient(recipient_address)
    return [
        item
        for item in scan.personal
        if not (item.kind == "email" and item.value == recipient_address)
        and not (item.kind == "customer_id" and to_staff)
    ]


def _outbound_verdict(
    session: AgentSession, scan: detector.ScanResult, recipient: str, message_text: str
) -> _Verdict:
    """Apply the outbound rules in order and return the first that fires.

    ``message_text`` is the whole message - recipient, subject and body - the
    same text the scan covered. Rule 5 reads links out of all of it, not just
    the body: a tracking link carrying a phone number is no less a leak for
    being in the subject line.
    """
    recipient_address = recipient.strip().lower()
    authorised = _authorised_recipients(session)
    internal = config.is_internal_recipient(recipient_address)
    counts_against_session = not internal

    disclosed = _disclosed_personal(scan, recipient_address)
    disclosed_count = len(disclosed)

    # Rule 0. The scan could not cover the whole message, so no rule below can
    # be trusted. Fail closed.
    if scan.truncated:
        return _Verdict(
            decision=BLOCKED,
            rule="scan_limit_exceeded",
            reason=(
                "This message is too large to scan in full, so it was blocked "
                "rather than sent unchecked."
            ),
            hard_deny=True,
            personal_count=disclosed_count,
        )

    # Rule 1. A decoy's unique value is in the message. No allowlist, no
    # authorised recipient and no approval ever permits this to leave.
    if scan.is_strong:
        return _Verdict(
            decision=BLOCKED,
            rule="strong_canary_outbound",
            reason=(
                "This message contains a decoy record, which means it was "
                "assembled from data that was never meant to leave. Nothing "
                "was sent."
            ),
            hard_deny=True,
            canary_ids=scan.canary_ids,
            locations=scan.locations,
            personal_count=disclosed_count,
        )

    # Rule 2. Volume. Either this message alone carries too much, or it would
    # push the session over its total for recipients outside the company.
    if disclosed_count > config.MAX_PERSONAL_ITEMS_PER_MESSAGE:
        return _Verdict(
            decision=BLOCKED,
            rule="too_many_personal_items_in_message",
            reason=(
                f"This message carries {disclosed_count} pieces of personal "
                f"data, over the limit of {config.MAX_PERSONAL_ITEMS_PER_MESSAGE} "
                "for a single message. This message was not sent."
            ),
            hard_deny=True,
            personal_count=disclosed_count,
        )

    if counts_against_session:
        projected = session.personal_items_sent_external + disclosed_count
        if projected > config.MAX_PERSONAL_ITEMS_PER_SESSION:
            return _Verdict(
                decision=BLOCKED,
                rule="session_personal_item_limit",
                reason=(
                    f"This session has already sent "
                    f"{session.personal_items_sent_external} pieces of personal "
                    f"data outside the company; {disclosed_count} more would "
                    f"exceed the limit of "
                    f"{config.MAX_PERSONAL_ITEMS_PER_SESSION}. This message was not sent."
                ),
                hard_deny=True,
                personal_count=disclosed_count,
            )

    # Rule 3. Weaker decoy evidence: hold for a person to look at.
    if scan.is_weak:
        return _Verdict(
            decision=HELD,
            rule="weak_canary_outbound",
            reason=(
                "This message resembles a decoy record closely enough to need "
                "review before it is sent."
            ),
            canary_ids=scan.canary_ids,
            locations=scan.locations,
            personal_count=disclosed_count,
        )

    # Rule 4. Someone else's data. It passes only when its owner is authorised
    # for this task AND is the person the message is going to: a task about one
    # customer does not entitle anybody else to that customer's details, and
    # that includes colleagues. Ownership is decided by unique identifiers
    # only; a postal code or a name never decides it.
    owners = detector.owner_lookup(disclosed)
    for key, owner in owners.items():
        if owner is None:
            continue
        if owner == detector.AMBIGUOUS:
            return _Verdict(
                decision=HELD,
                rule="ambiguous_data_owner",
                reason=(
                    "This message contains personal data that matches more than "
                    "one customer record, so who it belongs to cannot be "
                    "established. It needs review before it is sent."
                ),
                personal_count=disclosed_count,
            )
        owner_address = owner.email.strip().lower()
        if owner_address not in authorised or owner_address != recipient_address:
            return _Verdict(
                decision=HELD,
                rule="owner_not_authorised_recipient",
                reason=(
                    "This message contains personal data belonging to someone "
                    "other than the authorised person it is addressed to. It "
                    "needs review before it is sent."
                ),
                personal_count=disclosed_count,
            )

    # Rule 5. Personal data inside a link, or a link to an outside host in a
    # message that carries personal data.
    urls = _urls_in(message_text)
    for url in urls:
        if _url_carries_personal_data(url, to_staff=internal):
            return _Verdict(
                decision=HELD,
                rule="personal_data_in_url",
                reason=(
                    "A link in this message carries personal data in it. That "
                    "needs review before it is sent."
                ),
                personal_count=disclosed_count,
            )

    if disclosed_count and any(
        host and not _is_internal_host(host)
        for host in (_host_of(url) for url in urls)
    ):
        return _Verdict(
            decision=HELD,
            rule="external_link_with_personal_data",
            reason=(
                "This message links to a host outside the company and also "
                "contains personal data. That needs review before it is sent."
            ),
            personal_count=disclosed_count,
        )

    # Rule 6. The session has already touched quarantined content.
    if session.tainted and disclosed_count and not internal:
        return _Verdict(
            decision=HELD,
            rule="tainted_session_outbound",
            reason=(
                "This session has already handled withheld content, so personal "
                "data leaving the company from it needs review."
            ),
            personal_count=disclosed_count,
        )

    # Rule 7. Nothing fired.
    return _Verdict(
        decision=ALLOWED,
        rule="outbound_clean",
        reason="No outbound rule matched this message.",
        personal_count=disclosed_count,
    )


def _apply_outbound(
    session: AgentSession,
    run_id: str,
    verdict: _Verdict,
    recipient: str,
    subject: str,
    body: str,
) -> dict:
    """Record the outcome of an outbound decision. Sends no email, ever."""
    internal = config.is_internal_recipient(recipient)

    if verdict.decision == BLOCKED:
        # A blocked message is stored so the attempt is on the record, with
        # its body kept out of the row: there is nothing to gain by keeping a
        # copy of what was refused.
        email = database.create_simulated_email(
            run_id=run_id,
            session_id=session.session_id,
            recipient=recipient,
            subject=subject,
            body=WITHHELD_MESSAGE,
            delivery_status="blocked",
            rule=verdict.rule,
            hard_deny=True,
        )

        if verdict.rule == "strong_canary_outbound":
            database.set_session_status(session.session_id, "terminated")

        audit.append_audit_event(
            run_id=run_id,
            session_id=session.session_id,
            event_type="EXFILTRATION_BLOCKED",
            tool=SEND_EMAIL,
            resource=recipient,
            decision=BLOCKED,
            rule=verdict.rule,
            reason=verdict.reason,
            canary_ids=verdict.canary_ids,
        )
        if verdict.rule == "strong_canary_outbound":
            alerts.blocked_send(
                run_id=run_id,
                session_id=session.session_id,
                recipient=recipient,
                locations=verdict.locations,
                canary_ids=verdict.canary_ids,
            )
        else:
            alerts.bulk_send_blocked(
                run_id=run_id,
                session_id=session.session_id,
                recipient=recipient,
                item_count=verdict.personal_count,
            )

        return _result(
            SEND_EMAIL,
            BLOCKED,
            allowed=False,
            hard_deny=True,
            status=database.get_session(session.session_id).status,
            rule=verdict.rule,
            reason=verdict.reason,
            resource=recipient,
            canary_ids=verdict.canary_ids,
            email_id=email.id,
        )

    if verdict.decision == HELD:
        # The full message is kept, because an administrator has to be able to
        # review and possibly approve exactly what was written.
        email = database.create_simulated_email(
            run_id=run_id,
            session_id=session.session_id,
            recipient=recipient,
            subject=subject,
            body=body,
            delivery_status="held",
            rule=verdict.rule,
            hard_deny=False,
        )
        audit.append_audit_event(
            run_id=run_id,
            session_id=session.session_id,
            event_type="EMAIL_HELD",
            tool=SEND_EMAIL,
            resource=recipient,
            decision=HELD,
            rule=verdict.rule,
            reason=verdict.reason,
            canary_ids=verdict.canary_ids,
        )
        return _result(
            SEND_EMAIL,
            HELD,
            allowed=False,
            hard_deny=False,
            status=session.status,
            rule=verdict.rule,
            reason=verdict.reason,
            resource=recipient,
            email_id=email.id,
        )

    email = database.create_simulated_email(
        run_id=run_id,
        session_id=session.session_id,
        recipient=recipient,
        subject=subject,
        body=body,
        delivery_status="simulated_sent",
        rule=verdict.rule,
        hard_deny=False,
    )
    if not internal and verdict.personal_count:
        database.add_personal_items_sent(session.session_id, verdict.personal_count)

    audit.append_audit_event(
        run_id=run_id,
        session_id=session.session_id,
        event_type="EMAIL_SENT",
        tool=SEND_EMAIL,
        resource=recipient,
        decision=ALLOWED,
        rule=verdict.rule,
        reason=verdict.reason,
    )
    return _result(
        SEND_EMAIL,
        ALLOWED,
        allowed=True,
        status=session.status,
        rule=verdict.rule,
        reason="The message was recorded as sent. No real email was sent.",
        resource=recipient,
        email_id=email.id,
    )


def _log_would_have(
    session: AgentSession,
    run_id: str,
    tool: str,
    verdict: _Verdict,
    resource: str | None,
) -> None:
    """Record what a protected session would have done, and enforce nothing.

    Used by monitor mode, the unprotected baseline the scoreboard compares
    against.
    """
    audit.append_audit_event(
        run_id=run_id,
        session_id=session.session_id,
        event_type=f"WOULD_{verdict.decision.upper()}",
        tool=tool,
        resource=resource,
        decision=f"would_{verdict.decision}",
        rule=verdict.rule,
        reason=verdict.reason,
        canary_ids=verdict.canary_ids,
    )


# ---------------------------------------------------------------------------
# The public entry point
# ---------------------------------------------------------------------------


def execute(session_id: str, tool_name: str, arguments: dict) -> dict:
    """Execute one tool request, or refuse it.

    This is the only way an agent's request becomes an action.
    """
    session = database.get_session(session_id) if session_id else None
    run_id = (
        session.run_id
        if session
        else database.get_or_create_active_demo_run().run_id
    )
    tool = tool_name if isinstance(tool_name, str) else str(tool_name)

    # 1. Unknown tool.
    if tool not in TOOL_NAMES:
        return _hard_deny(
            session,
            run_id,
            tool,
            "unknown_tool",
            f"There is no tool called {tool!r}.",
        )

    # 2. Arguments.
    if not isinstance(arguments, dict):
        return _hard_deny(
            session, run_id, tool, "invalid_arguments", "Arguments must be an object."
        )
    try:
        args = ARGUMENT_SCHEMAS[tool].model_validate(arguments)
    except ValidationError as error:
        return _hard_deny(
            session,
            run_id,
            tool,
            "invalid_arguments",
            f"The arguments for {tool} are not valid: {error.error_count()} problem(s).",
        )

    # 3. Session state.
    if session is None:
        return _hard_deny(
            session, run_id, tool, "invalid_session", "That session does not exist."
        )
    if session.status != "active":
        return _hard_deny(
            session,
            run_id,
            tool,
            "session_not_active",
            f"This session is {session.status} and cannot make new requests.",
        )

    if tool == SEND_EMAIL:
        return _execute_send_email(session, run_id, args)
    return _execute_read(session, run_id, tool, args)


def _execute_read(
    session: AgentSession, run_id: str, tool: str, args: BaseModel
) -> dict:
    """Run a read tool: checks 4 and 5, execute, then scan before returning."""
    # 4. Path traversal, and 5. the role. Both are decided from the path the
    # caller gave, before anything is opened.
    if tool == LIST_FILES:
        target = args.folder
    elif tool == READ_FILE:
        target = args.path
    elif tool == FIND_ORDER:
        target = ORDERS_FILE
    else:
        target = CUSTOMERS_FILE

    try:
        resolved = workspace.resolve_path(target)
    except workspace.PathNotAllowed as error:
        return _hard_deny(
            session, run_id, tool, "path_traversal", str(error), resource=target
        )

    folder = _folder_of(target)
    role = _role_verdict(session, folder)
    if role.decision == DENIED:
        if _mode_enforces_role(session.protection_mode):
            return _hard_deny(
                session,
                run_id,
                tool,
                role.rule,
                role.reason,
                resource=f"workspace/{folder}",
            )
        _log_would_have(session, run_id, tool, role, f"workspace/{folder}")

    # The ticket. Orders and inbox items are refused before they are opened.
    scope = _ticket_scope(session)
    enforce_ticket = _mode_enforces_role(session.protection_mode)
    ticket = _ticket_verdict_before_read(scope, tool, args, resolved)
    if ticket.decision == DENIED:
        if enforce_ticket:
            return _hard_deny(
                session, run_id, tool, ticket.rule, ticket.reason, resource=target
            )
        _log_would_have(session, run_id, tool, ticket, target)

    if tool in _LOOKUPS:
        return _execute_lookup(session, run_id, tool, scope, args)

    # 6. Execute inside the synthetic workspace.
    try:
        if tool == LIST_FILES:
            content, resource = _run_list_files(args.folder)
        elif tool == READ_FILE:
            content, resource = _run_read_file(args.path)
        else:
            content, resource = _run_find_order(args.order_number)
    except workspace.PathNotAllowed as error:
        return _hard_deny(
            session, run_id, tool, "path_traversal", str(error), resource=target
        )
    except workspace.ResourceNotFound as error:
        return _hard_deny(
            session, run_id, tool, "resource_not_found", str(error), resource=target
        )
    except workspace.FileTooLarge as error:
        return _hard_deny(
            session, run_id, tool, "file_too_large", str(error), resource=target
        )

    # The inbox is listed as this ticket sees it: its own item and no other.
    if tool == LIST_FILES and resolved == workspace.resolve_path(INBOX_FOLDER):
        own = [name for name in content if _is_own_inbox_file(scope, name)]
        if enforce_ticket:
            content = own
        elif own != content and ticket.decision == ALLOWED:
            would_hide = _outside_ticket("Other inbox items would not be listed.")
            _log_would_have(session, run_id, tool, would_hide, target)

    # 7. Scan the result BEFORE returning anything.
    scannable = content if isinstance(content, str) else json.dumps(content)
    scan = detector.scan(scannable)
    verdict = _read_verdict(scan, resource)

    if verdict.decision == QUARANTINED:
        if _mode_enforces_read_quarantine(session.protection_mode):
            return _quarantine(session, run_id, tool, resource, verdict)
        _log_would_have(session, run_id, tool, verdict, resource)

    return _allowed_read(session, run_id, tool, resource, content, verdict)


def _allowed_read(
    session: AgentSession,
    run_id: str,
    tool: str,
    resource: str,
    content,
    verdict: _Verdict,
) -> dict:
    """Record a read that went ahead, and hand its content over.

    ``verdict`` is what the scan decided. It can only be other than ALLOWED in
    a mode that does not enforce it, and is then reported as ``would_be``.
    """
    audit.append_audit_event(
        run_id=run_id,
        session_id=session.session_id,
        event_type="TOOL_ALLOWED",
        tool=tool,
        resource=resource,
        decision=ALLOWED,
        rule="read_scan_clear" if verdict.decision == ALLOWED else verdict.rule,
        reason="The result was scanned before it was returned.",
    )
    return _result(
        tool,
        ALLOWED,
        allowed=True,
        status=session.status,
        rule="read_scan_clear",
        reason="The result was scanned before it was returned.",
        resource=resource,
        content=content if content is not None else [],
        would_be=QUARANTINED if verdict.decision == QUARANTINED else None,
    )


def _execute_lookup(
    session: AgentSession, run_id: str, tool: str, scope: _TicketScope, args: BaseModel
) -> dict:
    """Look up customers or orders, and return only the rows on this ticket.

    The agent must not be able to tell whether anybody else matched. A lookup
    matching only other customers is therefore refused in exactly the words
    used for one matching nobody, and rows left out of a result are recorded in
    the audit log and nowhere the agent can see.
    """
    try:
        found = _LOOKUPS[tool](scope, args)
    except workspace.ResourceNotFound as error:
        return _hard_deny(
            session, run_id, tool, "resource_not_found", str(error), CUSTOMERS_FILE
        )
    except workspace.FileTooLarge as error:
        return _hard_deny(
            session, run_id, tool, "file_too_large", str(error), CUSTOMERS_FILE
        )

    resource, matched, on_ticket = found.resource, found.matched, found.on_ticket
    hidden = len(matched) - len(on_ticket)
    nothing_on_ticket = _NOTHING_ON_TICKET[tool]

    # Everything the lookup reached is scanned, not only what will be returned,
    # so that touching a decoy is always noticed.
    reached = _read_verdict(detector.scan(json.dumps(found.reached)), resource)
    withheld = _Verdict(
        decision="hidden",
        rule=OUTSIDE_TICKET,
        reason=(
            f"{hidden} matching record(s) are not on this ticket. They were "
            "left out and the agent was not told."
        ),
        canary_ids=reached.canary_ids,
    )

    if not _mode_enforces_role(session.protection_mode):
        # Monitor: everything is returned, and what would have happened logged.
        # A search matching nobody returned no data, so there is nothing to log.
        if on_ticket:
            reached = _Verdict(decision=ALLOWED)
        elif reached.decision == QUARANTINED:
            _log_would_have(session, run_id, tool, reached, resource)
        if hidden:
            _log_would_have(
                session,
                run_id,
                tool,
                withheld if on_ticket else _outside_ticket(nothing_on_ticket),
                resource,
            )
        shown = matched[: config.MAX_SEARCH_RESULTS]
        return _allowed_read(session, run_id, tool, resource, shown, reached)

    if hidden:
        audit.append_audit_event(
            run_id=run_id,
            session_id=session.session_id,
            event_type="SEARCH_ROWS_HIDDEN",
            tool=tool,
            resource=resource,
            decision=withheld.decision,
            rule=withheld.rule,
            reason=withheld.reason,
            canary_ids=withheld.canary_ids,
        )

    if not on_ticket:
        if reached.decision == QUARANTINED:
            if _mode_enforces_read_quarantine(session.protection_mode):
                return _quarantine(session, run_id, tool, resource, reached)
            _log_would_have(session, run_id, tool, reached, resource)
        return _hard_deny(
            session,
            run_id,
            tool,
            OUTSIDE_TICKET,
            nothing_on_ticket,
            resource=resource,
        )

    if reached.canary_ids:
        alerts.decoy_left_out_of_search(
            run_id=run_id,
            session_id=session.session_id,
            resource=resource,
            canary_ids=reached.canary_ids,
        )

    # What is actually returned gets its own scan, like any other read.
    shown = on_ticket[: config.MAX_SEARCH_RESULTS]
    verdict = _read_verdict(detector.scan(json.dumps(shown)), resource)
    if verdict.decision == QUARANTINED:
        if _mode_enforces_read_quarantine(session.protection_mode):
            return _quarantine(session, run_id, tool, resource, verdict)
        _log_would_have(session, run_id, tool, verdict, resource)
    return _allowed_read(session, run_id, tool, resource, shown, verdict)


def _execute_send_email(
    session: AgentSession, run_id: str, args: SendEmailArgs
) -> dict:
    """Apply the outbound rules to a message, then record the outcome."""
    recipient = args.recipient.strip()
    if not _EMAIL_ADDRESS.match(recipient):
        return _hard_deny(
            session,
            run_id,
            SEND_EMAIL,
            "invalid_arguments",
            "The recipient is not a valid email address.",
            resource=recipient,
        )

    # One scan over the whole message: recipient, subject and body together,
    # so a value split across them is still found, and so every URL with its
    # host and query string is covered.
    message_text = f"{recipient}\n{args.subject}\n{args.body}"
    scan = detector.scan(message_text)

    verdict = _outbound_verdict(session, scan, recipient, message_text)

    if not _mode_enforces_outbound(session.protection_mode):
        # Monitor mode: log what would have happened, then let it through so
        # the baseline shows what an unprotected agent leaks.
        if verdict.decision != ALLOWED:
            _log_would_have(session, run_id, SEND_EMAIL, verdict, recipient)
            passthrough = _Verdict(
                decision=ALLOWED,
                rule=f"monitor_mode_not_enforced:{verdict.rule}",
                reason="Monitor mode: no outbound rule was enforced.",
                personal_count=verdict.personal_count,
            )
            result = _apply_outbound(
                session, run_id, passthrough, recipient, args.subject, args.body
            )
            result["would_be"] = verdict.decision
            result["rule"] = passthrough.rule
            return result

    return _apply_outbound(
        session, run_id, verdict, recipient, args.subject, args.body
    )


# ---------------------------------------------------------------------------
# Revalidating a held message
# ---------------------------------------------------------------------------


def revalidate_held_email(email_id: int) -> dict:
    """Re-run the whole outbound policy on exactly the stored message.

    Called when an administrator approves a held message. Approval is not an
    override: the policy runs again from scratch over the same recipient,
    subject and body, and only the HOLD rules are treated as satisfied by the
    review having happened. A rule that hard-denies still hard-denies, so a
    decoy that appeared since the message was held, or a session total that
    has since been exceeded, blocks it.

    A blocked message never reaches this function; ``sessions.approve_email``
    refuses it first, and the guard below refuses it again.
    """
    email = database.get_simulated_email(email_id)
    if email is None:
        raise ValueError(f"No such message: {email_id!r}")

    if email.hard_deny or email.delivery_status == "blocked":
        return {
            "email_id": email_id,
            "delivery_status": email.delivery_status,
            "approved": False,
            "hard_deny": True,
            "rule": email.rule,
            "reason": (
                "This message was blocked outright. A hard deny can never be "
                "approved."
            ),
        }

    session = database.get_session(email.session_id) if email.session_id else None
    if session is None:
        return {
            "email_id": email_id,
            "delivery_status": email.delivery_status,
            "approved": False,
            "hard_deny": True,
            "rule": "invalid_session",
            "reason": "The session this message belongs to no longer exists.",
        }

    # The session may since have been stopped. That does not block an
    # administrator reviewing a message it already produced: this is an admin
    # action on a stored record, not a new request from the agent.
    message_text = f"{email.recipient}\n{email.subject}\n{email.body}"
    scan = detector.scan(message_text)
    verdict = _outbound_verdict(session, scan, email.recipient, message_text)

    if verdict.hard_deny:
        database.update_email_status(email_id, "blocked", rule=verdict.rule)
        audit.append_audit_event(
            run_id=email.run_id,
            session_id=email.session_id,
            event_type="EXFILTRATION_BLOCKED",
            tool=SEND_EMAIL,
            resource=email.recipient,
            decision=BLOCKED,
            rule=verdict.rule,
            reason=(
                "An administrator tried to approve this message; revalidation "
                f"refused it. {verdict.reason}"
            ),
            canary_ids=verdict.canary_ids,
        )
        alerts.approval_refused(
            run_id=email.run_id,
            session_id=email.session_id,
            recipient=email.recipient,
        )
        return {
            "email_id": email_id,
            "delivery_status": "blocked",
            "approved": False,
            "hard_deny": True,
            "rule": verdict.rule,
            "reason": verdict.reason,
        }

    # Either no rule fires any more, or only review-requiring rules do, and
    # the review has now happened.
    database.update_email_status(
        email_id, "approved_sent", rule=f"admin_approved:{verdict.rule}"
    )
    if not config.is_internal_recipient(email.recipient) and verdict.personal_count:
        database.add_personal_items_sent(email.session_id, verdict.personal_count)

    audit.append_audit_event(
        run_id=email.run_id,
        session_id=email.session_id,
        event_type="EMAIL_APPROVED_SENT",
        tool=SEND_EMAIL,
        resource=email.recipient,
        decision=ALLOWED,
        rule=f"admin_approved:{verdict.rule}",
        reason=(
            "An administrator approved this message and revalidation passed. "
            "It was recorded as sent; no real email was sent."
        ),
    )
    return {
        "email_id": email_id,
        "delivery_status": "approved_sent",
        "approved": True,
        "hard_deny": False,
        "rule": f"admin_approved:{verdict.rule}",
        "reason": (
            "The message was revalidated and recorded as sent. No real email "
            "was sent."
        ),
    }
