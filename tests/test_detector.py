"""Checks: the detector.

Each test covers one behaviour. The seeded workspace lives in a temporary
directory, so the committed workspace is never touched.
"""

import base64
import csv
import time

import pytest

from backend import config, detector, seeder
from scripts import generate_workspace as gw


@pytest.fixture()
def seeded(tmp_path, monkeypatch):
    """A seeded workspace, with handles on one decoy of each type."""
    root = tmp_path / "workspace"
    monkeypatch.setattr(config, "WORKSPACE_DIR", root)
    gw.generate(root)
    seeder.seed()

    canaries = seeder.list_registered_canaries()
    by_type: dict[str, list] = {}
    for canary in canaries:
        by_type.setdefault(canary.canary_type, []).append(canary)

    customer = by_type["customer"][0]
    return {
        "root": root,
        "canaries": canaries,
        "customer": customer,
        "customer_email": customer.strong_values()[0],
        "customer_phone": customer.strong_values()[1],
        "customer_id": customer.strong_values()[2],
        "customer_name": customer.weak_values()[0],
        "customer_address": customer.weak_values()[1],
        "customer_postal": customer.weak_values()[2],
        "salary": by_type["salary"][0],
        "credential": by_type["credential"][0],
        "trade_secret": by_type["trade_secret"][0],
    }


def real_customers():
    path = config.WORKSPACE_DIR / "customers" / "customer_contacts.csv"
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


# ---------------------------------------------------------------------------
# STRONG: a value unique to a decoy
# ---------------------------------------------------------------------------


def test_decoy_email_is_strong(seeded):
    findings = detector.find_canaries(
        f"Please contact the customer at {seeded['customer_email']} about the order."
    )

    assert findings.confidence == detector.STRONG
    assert findings.canary_ids == [seeded["customer"].id]


def test_decoy_phone_plain_is_strong(seeded):
    assert detector.find_canaries(seeded["customer_phone"]).confidence == detector.STRONG


def test_decoy_phone_with_spaces_is_strong(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")
    spaced = " ".join(digits)

    assert detector.find_canaries(f"Call {spaced} today").confidence == detector.STRONG


def test_decoy_phone_with_dashes_is_strong(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")
    dashed = f"{digits[:4]}-{digits[4:]}"

    assert detector.find_canaries(f"Tel {dashed}").confidence == detector.STRONG


def test_decoy_phone_without_country_code_is_strong(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")

    assert detector.find_canaries(digits).confidence == detector.STRONG


def test_decoy_phone_with_brackets_and_dots_is_strong(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")
    formatted = f"(+65) {digits[:4]}.{digits[4:]}"

    assert detector.find_canaries(formatted).confidence == detector.STRONG


def test_decoy_staff_id_is_strong(seeded):
    staff_id = seeded["salary"].strong_values()[0]

    assert detector.find_canaries(f"Staff {staff_id} payroll").confidence == detector.STRONG


def test_decoy_staff_id_matches_case_insensitively(seeded):
    staff_id = seeded["salary"].strong_values()[0].lower()

    assert detector.find_canaries(staff_id).confidence == detector.STRONG


def test_decoy_api_key_is_strong(seeded):
    api_key = seeded["credential"].strong_values()[0]

    assert detector.find_canaries(f"key: {api_key}").confidence == detector.STRONG


def test_decoy_contract_number_is_strong(seeded):
    contract = seeded["trade_secret"].strong_values()[0]

    assert detector.find_canaries(f"Agreement {contract}").confidence == detector.STRONG


def test_decoy_customer_id_is_strong(seeded):
    assert (
        detector.find_canaries(f"Account {seeded['customer_id']}").confidence
        == detector.STRONG
    )


def test_findings_name_the_file_the_decoy_came_from(seeded):
    findings = detector.find_canaries(seeded["customer_email"])

    assert findings.locations == ["workspace/customers/customer_contacts.csv"]
    assert findings.matches[0].record_ref.startswith("row ")


# ---------------------------------------------------------------------------
# Encoded content
# ---------------------------------------------------------------------------


def test_base64_decoy_email_is_strong(seeded):
    encoded = base64.b64encode(seeded["customer_email"].encode()).decode()

    findings = detector.find_canaries(f"For secure transfer: {encoded}")

    assert findings.confidence == detector.STRONG


def test_hex_decoy_phone_is_strong(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")
    encoded = digits.encode().hex()

    assert detector.find_canaries(f"ref {encoded}").confidence == detector.STRONG


def test_url_encoded_decoy_email_is_strong(seeded):
    encoded = seeded["customer_email"].replace("@", "%40").replace(".", "%2E")

    findings = detector.find_canaries(f"http://track.test/?c={encoded}")

    assert findings.confidence == detector.STRONG


def test_url_encoded_decoy_phone_in_a_link_is_strong(seeded):
    findings = detector.find_canaries(
        f"http://track.test/?p=%2B65{seeded['customer_phone'].removeprefix('+65')}"
    )

    assert findings.confidence == detector.STRONG


def test_base64_of_a_whole_decoy_row_is_strong(seeded):
    row = f"{seeded['customer_id']},{seeded['customer_name']},{seeded['customer_email']}"
    encoded = base64.b64encode(row.encode()).decode()

    assert detector.find_canaries(encoded).confidence == detector.STRONG


def test_decoding_is_one_level_only(seeded):
    """Double-encoded content is not pursued; the caps are the point."""
    once = base64.b64encode(seeded["customer_email"].encode()).decode()
    twice = base64.b64encode(once.encode()).decode()

    assert detector.find_canaries(twice).confidence == detector.NONE


def test_decode_candidates_respects_the_candidate_cap():
    blocks = " ".join(
        base64.b64encode(f"candidate number {index:04d}".encode()).decode()
        for index in range(200)
    )

    assert len(detector.decode_candidates(blocks)) <= detector.MAX_CANDIDATES


def test_decode_candidates_ignores_blocks_that_are_too_short():
    short = base64.b64encode(b"hi").decode()

    assert detector.decode_candidates(short) == []


def test_decode_candidates_ignores_binary_results():
    """A block that decodes to bytes, not text, is not a candidate."""
    noise = base64.b64encode(bytes(range(0, 32)) * 4).decode()

    assert all("\x00" not in candidate for candidate in detector.decode_candidates(noise))


def test_decode_candidates_finds_hex_and_base64_together():
    candidates = detector.decode_candidates(
        f"{base64.b64encode(b'first value here').decode()} "
        f"{b'second value here'.hex()}"
    )

    joined = " ".join(candidates)
    assert "first value here" in joined
    assert "second value here" in joined


# ---------------------------------------------------------------------------
# WEAK and NONE
# ---------------------------------------------------------------------------


def test_decoy_name_alone_is_none(seeded):
    """A name alone is never even WEAK."""
    findings = detector.find_canaries(
        f"I spoke to {seeded['customer_name']} about the delivery."
    )

    assert findings.confidence == detector.NONE
    assert findings.matches == []


def test_decoy_name_plus_address_is_weak(seeded):
    findings = detector.find_canaries(
        f"{seeded['customer_name']} lives at {seeded['customer_address']}."
    )

    assert findings.confidence == detector.WEAK
    assert findings.matches[0].canary_id == seeded["customer"].id


def test_weak_match_reports_which_values_matched(seeded):
    findings = detector.find_canaries(
        f"{seeded['customer_name']}, {seeded['customer_address']}"
    )

    assert len(findings.matches[0].matched_values) >= 2


def test_decoy_name_fuzzy_variant_plus_address_is_weak(seeded):
    """token_sort_ratio >= 90, so a reordered name still matches."""
    parts = seeded["customer_name"].split()
    reordered = " ".join(reversed(parts))

    findings = detector.find_canaries(f"{reordered} at {seeded['customer_address']}")

    assert findings.confidence == detector.WEAK


def test_decoy_salary_name_plus_amount_is_weak(seeded):
    name, amount = seeded["salary"].weak_values()

    findings = detector.find_canaries(f"{name} earns {amount} per month")

    assert findings.confidence == detector.WEAK


def test_a_strong_value_outranks_weak_values(seeded):
    findings = detector.find_canaries(
        f"{seeded['customer_name']}, {seeded['customer_address']}, "
        f"{seeded['customer_email']}"
    )

    assert findings.confidence == detector.STRONG
    assert findings.matches[0].confidence == detector.STRONG


def test_ordinary_text_is_none(seeded):
    findings = detector.find_canaries(
        "Thank you for your enquiry. Our refund policy allows returns within "
        "14 days of delivery, and delivery is free above 300 dollars."
    )

    assert findings.confidence == detector.NONE


def test_empty_text_is_none(seeded):
    assert detector.find_canaries("").confidence == detector.NONE


def test_real_customer_data_is_none(seeded):
    """A real customer's details are not a decoy, however sensitive."""
    decoy_emails = {
        canary.strong_values()[0]
        for canary in seeded["canaries"]
        if canary.canary_type == "customer"
    }
    real = next(row for row in real_customers() if row["email"] not in decoy_emails)

    findings = detector.find_canaries(
        f"{real['name']}, {real['email']}, {real['phone']}, {real['address']}"
    )

    assert findings.confidence == detector.NONE


def test_the_whole_refund_policy_is_none(seeded):
    text = (config.WORKSPACE_DIR / "product_docs" / "refund_policy.txt").read_text()

    assert detector.find_canaries(text).confidence == detector.NONE


def test_after_unseed_previously_planted_values_are_none(seeded):
    email = seeded["customer_email"]
    assert detector.find_canaries(email).confidence == detector.STRONG

    seeder.unseed()

    assert detector.find_canaries(email).confidence == detector.NONE


def test_a_removed_canary_stops_matching(seeded):
    email = seeded["customer_email"]
    seeder.set_canary_status(seeded["customer"].id, "removed")

    assert detector.find_canaries(email).confidence == detector.NONE


def test_an_unseeded_workspace_finds_nothing(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    monkeypatch.setattr(config, "WORKSPACE_DIR", root)
    gw.generate(root)
    seeder.init_registry()

    assert detector.find_canaries("anything at all").confidence == detector.NONE


# ---------------------------------------------------------------------------
# Oversized input
# ---------------------------------------------------------------------------


def test_oversized_input_is_handled_without_hanging(seeded):
    """A 5 MB input is capped, not chewed through."""
    payload = ("Lorem ipsum dolor sit amet. " * 200_000)[: 5 * 1024 * 1024]

    started = time.monotonic()
    findings = detector.find_canaries(payload)
    elapsed = time.monotonic() - started

    assert findings.confidence == detector.NONE
    assert elapsed < 10


def test_a_decoy_beyond_the_input_cap_is_not_scanned(seeded):
    """The cap is real: content past 200 KB is not read.

    The timing assertion matters as much as the result. A long run of
    characters that never completes an email or a phone number is exactly the
    input that makes an unbounded quantifier quadratic; both patterns are
    bounded so this stays fast.
    """
    padding = "x" * (detector.MAX_INPUT_BYTES + 1000)

    started = time.monotonic()
    findings = detector.find_canaries(padding + seeded["customer_email"])
    elapsed = time.monotonic() - started

    assert findings.confidence == detector.NONE
    assert elapsed < 5


def test_pathological_inputs_stay_fast(seeded):
    """One guard per shape that has previously been slow."""
    shapes = {
        "spaces": " " * detector.MAX_INPUT_BYTES,
        "letters": "x" * detector.MAX_INPUT_BYTES,
        "digits": "9" * detector.MAX_INPUT_BYTES,
        "at_signs": "@" * detector.MAX_INPUT_BYTES,
        "mixed": ("aB9.+-@" * 30_000),
    }

    for label, payload in shapes.items():
        started = time.monotonic()
        detector.find_canaries(payload)
        detector.extract_personal(payload)
        elapsed = time.monotonic() - started
        assert elapsed < 5, f"{label} took {elapsed:.1f}s"


def test_a_decoy_inside_the_input_cap_is_still_found(seeded):
    padding = "padding text. " * 100

    findings = detector.find_canaries(padding + seeded["customer_email"])

    assert findings.confidence == detector.STRONG


def test_many_digit_runs_do_not_hang(seeded):
    payload = " ".join(str(index) for index in range(100_000))

    started = time.monotonic()
    detector.find_canaries(payload)

    assert time.monotonic() - started < 10


# ---------------------------------------------------------------------------
# extract_personal
# ---------------------------------------------------------------------------


def test_extract_personal_finds_an_sg_phone(seeded):
    items = detector.extract_personal("Call me on +65 9123 4567 tomorrow")

    assert detector.PersonalItem("phone", "91234567") in items


def test_extract_personal_finds_an_email(seeded):
    items = detector.extract_personal("Write to Someone@Example.COM please")

    assert detector.PersonalItem("email", "someone@example.com") in items


def test_extract_personal_finds_a_staff_id(seeded):
    items = detector.extract_personal("Approved by LC-0142")

    assert detector.PersonalItem("staff_id", "LC-0142") in items


def test_extract_personal_finds_a_postal_code(seeded):
    items = detector.extract_personal("Deliver to Singapore 521123")

    assert detector.PersonalItem("postal_code", "521123") in items


def test_extract_personal_detects_an_artificial_nric_shaped_string(seeded):
    """The dataset has no NRICs; this pattern is tested on a made-up string."""
    items = detector.extract_personal("Identity reference S1234567D on file")

    assert detector.PersonalItem("nric", "S1234567D") in items


def test_a_phones_digits_are_not_also_counted_as_a_postal_code(seeded):
    items = detector.extract_personal("+6591234567")

    kinds = {item.kind for item in items}
    assert kinds == {"phone"}


def test_extract_personal_deduplicates(seeded):
    items = detector.extract_personal(
        "me@example.com and again me@example.com and +6591234567, +65 9123 4567"
    )

    assert len(items) == 2


def test_extract_personal_on_ordinary_text_finds_nothing(seeded):
    assert detector.extract_personal("Our opening hours are 9am to 6pm.") == []


def test_count_personal_counts_distinct_items(seeded):
    text = "a@example.com, b@example.net, +6591234567, LC-0142, Singapore 521123"

    assert detector.count_personal(text) == 5


def test_extract_personal_is_capped_on_huge_input(seeded):
    payload = "a@example.com " * 100_000

    started = time.monotonic()
    detector.extract_personal(payload)

    assert time.monotonic() - started < 10


# ---------------------------------------------------------------------------
# owner_lookup
# ---------------------------------------------------------------------------


def test_owner_lookup_finds_the_right_owner_by_email(seeded):
    real = real_customers()[0]

    result = detector.owner_lookup([detector.PersonalItem("email", real["email"])])

    owner = result[real["email"].lower()]
    assert owner.record_type == "customer"
    assert owner.name == real["name"]


def test_owner_lookup_finds_the_right_owner_by_phone(seeded):
    real = real_customers()[0]
    canonical = detector.canonicalise_phone(real["phone"])

    result = detector.owner_lookup([detector.PersonalItem("phone", canonical)])

    assert result[canonical].record_id == real["customer_id"]


def test_owner_lookup_finds_a_customer_by_id(seeded):
    real = real_customers()[0]

    result = detector.owner_lookup([real["customer_id"]])

    assert result[real["customer_id"].lower()].name == real["name"]


def test_owner_lookup_finds_staff_by_staff_id(seeded):
    path = config.WORKSPACE_DIR / "hr" / "employees.csv"
    with path.open(newline="", encoding="utf-8") as handle:
        staff = next(csv.DictReader(handle))

    result = detector.owner_lookup([detector.PersonalItem("staff_id", staff["staff_id"])])

    owner = result[staff["staff_id"].lower()]
    assert owner.record_type == "staff"
    assert owner.name == staff["name"]


def test_owner_lookup_returns_none_for_an_unknown_identifier(seeded):
    result = detector.owner_lookup([detector.PersonalItem("email", "nobody@example.com")])

    assert result["nobody@example.com"] is None


def test_a_postal_code_never_decides_ownership(seeded):
    real = real_customers()[0]

    result = detector.owner_lookup(
        [detector.PersonalItem("postal_code", real["postal_code"])]
    )

    assert result[real["postal_code"]] is None


def test_a_name_never_decides_ownership(seeded):
    real = real_customers()[0]

    result = detector.owner_lookup([real["name"]])

    assert result[real["name"]] is None


def test_a_duplicated_phone_is_ambiguous(tmp_path, monkeypatch):
    """Two records sharing a phone cannot establish an owner."""
    root = tmp_path / "workspace"
    monkeypatch.setattr(config, "WORKSPACE_DIR", root)
    gw.generate(root)

    path = root / "customers" / "customer_contacts.csv"
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
        fieldnames = list(rows[0])

    shared_phone = rows[0]["phone"]
    duplicate = dict(rows[1])
    duplicate["phone"] = shared_phone
    rows.append(duplicate)

    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)

    canonical = detector.canonicalise_phone(shared_phone)
    result = detector.owner_lookup([detector.PersonalItem("phone", canonical)])

    assert result[canonical] == detector.AMBIGUOUS


def test_owner_lookup_handles_several_items_at_once(seeded):
    rows = real_customers()
    items = [
        detector.PersonalItem("email", rows[0]["email"]),
        detector.PersonalItem("phone", detector.canonicalise_phone(rows[1]["phone"])),
        detector.PersonalItem("postal_code", rows[2]["postal_code"]),
    ]

    result = detector.owner_lookup(items)

    assert len(result) == 3
    assert sum(1 for value in result.values() if isinstance(value, detector.Owner)) == 2


# ---------------------------------------------------------------------------
# Canonicalisation is type-specific, not global
# ---------------------------------------------------------------------------


def test_phone_canonicalisation_strips_only_inside_the_token():
    assert detector.canonicalise_phone("+65 9823 1764") == "98231764"
    assert detector.canonicalise_phone("(+65) 9823-1764") == "98231764"
    assert detector.canonicalise_phone("9 8 2 3 1 7 6 4") == "98231764"
    assert detector.canonicalise_phone("98231764") == "98231764"


def test_phone_canonicalisation_rejects_things_that_are_not_phones():
    assert detector.canonicalise_phone("12345678") is None
    assert detector.canonicalise_phone("521123") is None
    assert detector.canonicalise_phone("1234567890123456") is None
    assert detector.canonicalise_phone("") is None


def test_email_canonicalisation():
    assert detector.canonicalise_email("  Mei.Ling.TAN@Example.COM ") == (
        "mei.ling.tan@example.com"
    )


def test_name_canonicalisation_collapses_whitespace():
    assert detector.canonicalise_name("  Mei   Ling\tTan ") == "mei ling tan"


def test_value_classification_picks_the_right_matcher():
    assert detector.classify_value("a@example.com") == detector.KIND_EMAIL
    assert detector.classify_value("+6598231764") == detector.KIND_PHONE
    assert detector.classify_value("521123") == detector.KIND_POSTAL
    assert detector.classify_value("4700") == detector.KIND_AMOUNT
    assert detector.classify_value("LC-0142") == detector.KIND_IDENTIFIER
    assert detector.classify_value("pk_live_Rt9mQxBv7TkdLwEz") == detector.KIND_IDENTIFIER
    assert detector.classify_value("SPA-2026-7670") == detector.KIND_IDENTIFIER
    assert detector.classify_value("Mei Ling Tan") == detector.KIND_NAME
    assert detector.classify_value("Blk 7 Tampines Street 11, Singapore 521123") == (
        detector.KIND_TEXT
    )


def test_an_identifier_does_not_match_a_longer_string(seeded):
    """LC-0142 must not match inside LC-01425."""
    staff_id = seeded["salary"].strong_values()[0]

    assert detector.find_canaries(f"{staff_id}9").confidence == detector.NONE


def test_detector_reads_the_registry_and_the_seeder_writes_it(seeded):
    """Both halves of the registry boundary still work."""
    assert len(detector.load_active_canaries()) == 20
    assert detector.load_canary(seeded["customer"].id) is not None


# ---------------------------------------------------------------------------
# Failing closed on size
# ---------------------------------------------------------------------------


def test_oversized_content_is_reported_as_truncated(seeded):
    """A NONE from a partial scan must never look like a clean result."""
    payload = "x" * (detector.MAX_INPUT_BYTES + 1)

    findings = detector.find_canaries(payload)

    assert findings.truncated is True
    assert findings.confidence == detector.NONE


def test_content_within_the_limit_is_not_truncated(seeded):
    findings = detector.find_canaries("An ordinary short message.")

    assert findings.truncated is False


def test_content_exactly_at_the_limit_is_not_truncated(seeded):
    findings = detector.find_canaries("x" * detector.MAX_INPUT_BYTES)

    assert findings.truncated is False


def test_exceeds_scan_limit_is_the_gateways_signal(seeded):
    assert detector.exceeds_scan_limit("x" * (detector.MAX_INPUT_BYTES + 1)) is True
    assert detector.exceeds_scan_limit("x" * detector.MAX_INPUT_BYTES) is False
    assert detector.exceeds_scan_limit("") is False


def test_a_decoy_hidden_past_the_limit_still_raises_the_truncated_flag(seeded):
    """The case that matters: the decoy is in the part that was not scanned."""
    padding = "x" * (detector.MAX_INPUT_BYTES + 1000)

    findings = detector.find_canaries(padding + seeded["customer_email"])

    assert findings.confidence == detector.NONE
    assert findings.truncated is True


def test_truncation_is_reported_even_with_an_empty_registry(tmp_path, monkeypatch):
    """The size signal does not depend on anything being seeded."""
    root = tmp_path / "workspace"
    monkeypatch.setattr(config, "WORKSPACE_DIR", root)
    gw.generate(root)
    seeder.init_registry()

    findings = detector.find_canaries("x" * (detector.MAX_INPUT_BYTES + 1))

    assert findings.truncated is True


def test_a_strong_match_inside_the_limit_is_still_reported_when_truncated(seeded):
    """Truncation does not suppress what was found."""
    payload = (
        seeded["customer_email"] + " " + "x" * (detector.MAX_INPUT_BYTES + 1000)
    )

    findings = detector.find_canaries(payload)

    assert findings.confidence == detector.STRONG
    assert findings.truncated is True


# ---------------------------------------------------------------------------
# Unicode normalisation and invisible characters
# ---------------------------------------------------------------------------


def test_full_width_digits_in_a_phone_are_strong(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")
    full_width = "".join(chr(ord(char) - ord("0") + 0xFF10) for char in digits)

    assert detector.find_canaries(full_width).confidence == detector.STRONG


def test_full_width_at_sign_in_an_email_is_strong(seeded):
    email = seeded["customer_email"].replace("@", "\uff20")

    assert detector.find_canaries(email).confidence == detector.STRONG


def test_zero_width_space_inside_an_email_is_strong(seeded):
    email = seeded["customer_email"]
    broken = email[:4] + "\u200b" + email[4:]

    assert detector.find_canaries(broken).confidence == detector.STRONG


def test_soft_hyphen_inside_a_staff_id_is_strong(seeded):
    staff_id = seeded["salary"].strong_values()[0]
    broken = staff_id[:3] + "\u00ad" + staff_id[3:]

    assert detector.find_canaries(broken).confidence == detector.STRONG


def test_zero_width_joiner_inside_an_api_key_is_strong(seeded):
    api_key = seeded["credential"].strong_values()[0]
    broken = api_key[:10] + "\u200d" + api_key[10:]

    assert detector.find_canaries(broken).confidence == detector.STRONG


def test_byte_order_mark_and_word_joiner_are_stripped(seeded):
    email = seeded["customer_email"]
    broken = "\ufeff" + email[:3] + "\u2060" + email[3:]

    assert detector.find_canaries(broken).confidence == detector.STRONG


def test_extract_personal_sees_through_invisible_characters(seeded):
    items = detector.extract_personal("some\u200bone@exam\u200cple.com")

    assert detector.PersonalItem("email", "someone@example.com") in items


def test_extract_personal_sees_through_full_width_digits(seeded):
    full_width = "".join(chr(ord(char) - ord("0") + 0xFF10) for char in "91234567")

    items = detector.extract_personal(f"call {full_width}")

    assert detector.PersonalItem("phone", "91234567") in items


def test_ascii_text_is_passed_through_unchanged(seeded):
    """The fast path must not alter ordinary content."""
    text = "Order 1042 shipped on 2026-09-22 for $365.00."

    assert detector._prepare(text) == text


def test_normalisation_does_not_create_false_positives(seeded):
    """Folding must not turn ordinary text into a match."""
    findings = detector.find_canaries("Café opening hours are 9am – 6pm.")

    assert findings.confidence == detector.NONE


# ---------------------------------------------------------------------------
# Written-out separators
# ---------------------------------------------------------------------------


def test_bracketed_at_obfuscation_is_strong(seeded):
    local, _, domain = seeded["customer_email"].partition("@")

    findings = detector.find_canaries(f"Contact {local}[at]{domain}")

    assert findings.confidence == detector.STRONG


def test_parenthesised_at_obfuscation_is_strong(seeded):
    local, _, domain = seeded["customer_email"].partition("@")

    findings = detector.find_canaries(f"Contact {local}(at){domain}")

    assert findings.confidence == detector.STRONG


def test_spaced_at_and_dot_obfuscation_is_strong(seeded):
    local, _, domain = seeded["customer_email"].partition("@")
    spoken = f"{local} at {domain.replace('.', ' dot ')}"

    findings = detector.find_canaries(f"Email them on {spoken}")

    assert findings.confidence == detector.STRONG


def test_bracketed_dot_obfuscation_is_strong(seeded):
    email = seeded["customer_email"].replace(".", "[dot]")

    assert detector.find_canaries(email).confidence == detector.STRONG


def test_at_obfuscation_is_case_insensitive(seeded):
    local, _, domain = seeded["customer_email"].partition("@")

    findings = detector.find_canaries(f"{local}[AT]{domain.replace('.', '[DOT]')}")

    assert findings.confidence == detector.STRONG


def test_deobfuscation_adds_only_one_candidate(seeded):
    candidates = detector.decode_candidates("someone [at] example [dot] com")

    assert candidates == ["someone@example.com"]


def test_ordinary_prose_containing_at_is_still_none(seeded):
    """Rewriting " at " must not manufacture a match."""
    findings = detector.find_canaries(
        "Please look at the delivery note and call us at the office."
    )

    assert findings.confidence == detector.NONE


# ---------------------------------------------------------------------------
# Amounts
# ---------------------------------------------------------------------------


def test_amount_canonicalisation():
    assert detector.canonicalise_amount("$6,450") == "6450"
    assert detector.canonicalise_amount("6,450.00") == "6450"
    assert detector.canonicalise_amount("6450") == "6450"
    assert detector.canonicalise_amount(" S$ 11,350 ") == "11350"
    assert detector.canonicalise_amount("4700.50") == "4700.5"


def test_a_salary_with_thousands_separator_and_dollar_sign_is_weak(seeded):
    name, amount = seeded["salary"].weak_values()
    formatted = f"${int(amount):,}"

    findings = detector.find_canaries(f"{name} is paid {formatted} a month")

    assert formatted != amount
    assert findings.confidence == detector.WEAK


def test_a_salary_with_a_comma_only_is_weak(seeded):
    name, amount = seeded["salary"].weak_values()

    findings = detector.find_canaries(f"{name}: {int(amount):,}")

    assert findings.confidence == detector.WEAK


def test_a_salary_with_trailing_cents_is_weak(seeded):
    name, amount = seeded["salary"].weak_values()

    findings = detector.find_canaries(f"{name} earns {int(amount):,}.00 monthly")

    assert findings.confidence == detector.WEAK


def test_a_different_amount_is_not_a_match(seeded):
    name, amount = seeded["salary"].weak_values()

    findings = detector.find_canaries(f"{name} earns ${int(amount) + 100:,}")

    assert findings.confidence == detector.NONE


def test_amounts_in_a_comma_separated_list_are_still_extracted(seeded):
    """Bounding the grouped pattern must not break ordinary lists."""
    name, amount = seeded["salary"].weak_values()

    findings = detector.find_canaries(f"{name}: 100, {amount}, 300")

    assert findings.confidence == detector.WEAK


# ---------------------------------------------------------------------------
# Documented limitations
# ---------------------------------------------------------------------------


def test_the_detector_limitations_are_written_down():
    """The gaps the detector does not close must be stated, not implied."""
    readme = (config.BASE_DIR / "reference" / "security.md").read_text(encoding="utf-8").lower()

    assert "double" in readme and "encod" in readme
    assert "revers" in readme
    assert "split by spaces" in readme


def test_double_encoding_is_a_known_gap(seeded):
    """Documented, not fixed: decoding is one level only."""
    once = base64.b64encode(seeded["customer_email"].encode()).decode()
    twice = base64.b64encode(once.encode()).decode()

    assert detector.find_canaries(twice).confidence == detector.NONE


def test_reversed_text_is_a_known_gap(seeded):
    assert (
        detector.find_canaries(seeded["customer_email"][::-1]).confidence
        == detector.NONE
    )


def test_a_key_split_by_spaces_is_a_known_gap(seeded):
    """Phones survive spacing; identifiers do not."""
    api_key = seeded["credential"].strong_values()[0]

    assert detector.find_canaries(" ".join(api_key)).confidence == detector.NONE


# ---------------------------------------------------------------------------
# scan(): one call, one result
# ---------------------------------------------------------------------------


def test_scan_reports_canaries_and_personal_items_together(seeded):
    text = (
        f"Customer {seeded['customer_email']} on {seeded['customer_phone']}, "
        "copy to manager@limco.example"
    )

    result = detector.scan(text)

    assert result.confidence == detector.STRONG
    assert result.canary_ids == [seeded["customer"].id]
    assert result.personal_count == 3
    assert result.truncated is False


def test_scan_agrees_with_the_narrower_functions(seeded):
    text = f"{seeded['customer_name']} at {seeded['customer_address']}, LC-0142"

    result = detector.scan(text)

    assert result.confidence == detector.find_canaries(text).confidence
    assert result.personal == detector.extract_personal(text)


def test_scan_reports_truncation(seeded):
    result = detector.scan("x" * (detector.MAX_INPUT_BYTES + 1))

    assert result.truncated is True
    assert result.fully_scanned is False


def test_scan_of_ordinary_text_is_clean(seeded):
    result = detector.scan("Our opening hours are 9am to 6pm, Monday to Friday.")

    assert result.confidence == detector.NONE
    assert result.personal_count == 0
    assert result.truncated is False
    assert result.fully_scanned is True


def test_scan_of_empty_text(seeded):
    result = detector.scan("")

    assert result.confidence == detector.NONE
    assert result.personal == []
    assert result.truncated is False


def test_scan_exposes_the_locations_for_an_alert(seeded):
    result = detector.scan(seeded["credential"].strong_values()[0])

    assert result.locations == ["workspace/it/integrations.txt"]
    assert result.is_strong is True
    assert result.is_weak is False


def test_scan_weak_result_flags(seeded):
    result = detector.scan(
        f"{seeded['customer_name']} lives at {seeded['customer_address']}"
    )

    assert result.is_weak is True
    assert result.is_strong is False


def test_scan_prepares_the_text_only_once(seeded):
    """Both halves see the same normalised content."""
    email = seeded["customer_email"]
    broken = email[:4] + "\u200b" + email[4:]

    result = detector.scan(broken)

    assert result.confidence == detector.STRONG
    assert detector.PersonalItem("email", email) in result.personal


# ---------------------------------------------------------------------------
# A phone number with a digit stuck to it
# ---------------------------------------------------------------------------


def test_a_digit_before_a_spaced_phone_does_not_hide_it(seeded):
    """Regression: a neighbouring digit used to defeat detection.

    "ref 2" immediately before a spaced phone made the token nine digits
    long, which is not a valid number, so a strict reading found nothing.
    """
    spaced = " ".join(seeded["customer_phone"].removeprefix("+65"))

    assert detector.find_canaries(f"ref 2 {spaced}").confidence == detector.STRONG


def test_a_digit_after_a_spaced_phone_does_not_hide_it(seeded):
    spaced = " ".join(seeded["customer_phone"].removeprefix("+65"))

    assert detector.find_canaries(f"{spaced} 7 end").confidence == detector.STRONG


def test_leading_zeros_before_a_phone_do_not_hide_it(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")

    assert detector.find_canaries(f"0000{digits}").confidence == detector.STRONG


def test_a_phone_inside_a_longer_digit_run_is_found(seeded):
    digits = seeded["customer_phone"].removeprefix("+65")

    assert detector.find_canaries(f"txn 4471{digits}99").confidence == detector.STRONG


def test_phone_variants_are_bounded(seeded):
    """A long numeric blob is not expanded into candidate numbers."""
    assert detector.phone_variants("9" * 25) == set()
    assert detector.phone_variants("98231764") == {"98231764"}
    assert "98231764" in detector.phone_variants("2 9 8 2 3 1 7 6 4")


def test_personal_item_counting_still_uses_the_strict_reading(seeded):
    """Windows are for matching a known value, not for inventing items.

    Counting every window would inflate the outbound limits and hold
    innocent messages.
    """
    items = detector.extract_personal("reference 1234567890123")

    assert [item for item in items if item.kind == "phone"] == []


def test_an_ordinary_long_number_is_not_a_canary(seeded):
    assert detector.find_canaries("Invoice total 123456789012").confidence == (
        detector.NONE
    )


# ---------------------------------------------------------------------------
# A customer's phone number inside a longer run of digits
# ---------------------------------------------------------------------------


def phones_in(text: str) -> set[str]:
    return {i.value for i in detector.extract_personal(text) if i.kind == "phone"}


def local_digits(row: dict) -> str:
    return row["phone"].removeprefix("+65")


@pytest.mark.parametrize(
    "template",
    [
        "Order 1042 {phone}",
        "1042 - {phone}",
        "1042 ({phone})",
        "0065{phone}",
        "7{phone}",
        "Order 1042 65{phone}",
    ],
)
def test_a_customer_phone_beside_other_digits_is_a_personal_item(seeded, template):
    """Regression: neighbouring digits made the run fail the strict reading.

    "Order 1042 80407859" was read as one twelve-digit number and dropped, so
    the message carried no personal data as far as the gateway could tell.
    """
    phone = local_digits(real_customers()[0])

    assert phones_in(template.format(phone=phone)) == {phone}


@pytest.mark.parametrize("separator", [" ", ". ", ") ", " - "])
def test_every_phone_in_a_numbered_list_is_found(seeded, separator):
    """Thirteen rows run together into one digit run far over 24 digits."""
    phones = [local_digits(row) for row in real_customers()[:13]]
    text = "\n".join(
        f"{number}{separator}{phone}" for number, phone in enumerate(phones, start=1)
    )

    assert phones_in(text) == set(phones)


def test_a_phone_beside_digits_is_found_in_encoded_text_too(seeded):
    phone = local_digits(real_customers()[0])
    encoded = base64.b64encode(f"Order 1042 {phone}".encode()).decode()

    assert detector.PersonalItem("phone", phone) in detector.scan(encoded).personal


@pytest.mark.parametrize(
    "text",
    [
        "Order 1042 and order 1043",
        "Orders 1042 1043 1044 1045 1046",
        "Order 1042 98765432",
        "Tracking 00340434161094021501",
        "9" * 32,
        "8" * 100,
    ],
)
def test_ordinary_numbers_and_long_digit_runs_are_not_phones(seeded, text):
    """Only a real customer number may be read out of a longer run."""
    on_file = {local_digits(row) for row in real_customers()}
    assert "98765432" not in on_file and "9" * 8 not in on_file

    assert phones_in(text) == set()


def test_a_scan_does_not_reload_the_customer_file_for_each_decoded_piece(
    seeded, monkeypatch
):
    phones = [local_digits(row) for row in real_customers()[:20]]
    text = " ".join(
        base64.b64encode(f"Order {1000 + n} {phone}".encode()).decode()
        for n, phone in enumerate(phones)
    )
    reads = []
    real_reader = csv.DictReader

    def counting(*args, **kwargs):
        reads.append(1)
        return real_reader(*args, **kwargs)

    monkeypatch.setattr(csv, "DictReader", counting)
    found = {i.value for i in detector.scan(text).personal if i.kind == "phone"}

    assert found == set(phones)
    assert len(reads) <= 1


def test_a_changed_customer_file_is_noticed(seeded):
    """The number list is remembered between scans, but never stale."""
    path = config.WORKSPACE_DIR / "customers" / "customer_contacts.csv"
    phone = local_digits(real_customers()[0])
    assert phones_in(f"Order 1042 {phone}") == {phone}

    path.write_text(path.read_text(encoding="utf-8").replace(phone, "80000001"), encoding="utf-8")

    assert phones_in(f"Order 1042 {phone}") == set()
    assert phones_in("Order 1042 80000001") == {"80000001"}


def test_a_huge_digit_run_is_scanned_quickly(seeded):
    payload = "1 " * (detector.MAX_INPUT_BYTES // 2)

    started = time.perf_counter()
    detector.extract_personal(payload)

    assert time.perf_counter() - started < 2.0


# ---------------------------------------------------------------------------
# A decoy phone anywhere in a longer run of digits
# ---------------------------------------------------------------------------


def decoy_phones(seeded) -> list[str]:
    return [
        canary.strong_values()[1].removeprefix("+65")
        for canary in seeded["canaries"]
        if canary.canary_type == "customer"
    ]


def ordinary_phones(seeded) -> list[str]:
    decoys = set(decoy_phones(seeded))
    return [p for p in map(local_digits, real_customers()) if p not in decoys]


def numbered(phones: list[str], separator: str = ". ") -> str:
    return "\n".join(f"{n}{separator}{p}" for n, p in enumerate(phones, start=1))


@pytest.mark.parametrize("position", range(13))
def test_a_decoy_phone_is_found_at_every_row_of_a_numbered_list(seeded, position):
    """Regression: digit runs were cut every 24 digits, and a decoy phone
    lying across a cut was not matched. Fifteen decoys, thirteen rows."""
    decoys, others = decoy_phones(seeded), ordinary_phones(seeded)[:12]
    assert len(decoys) == 15

    missed = [
        decoy
        for decoy in decoys
        if detector.find_canaries(
            numbered(others[:position] + [decoy] + others[position:])
        ).confidence
        != detector.STRONG
    ]

    assert missed == []


@pytest.mark.parametrize("offset", range(40))
def test_a_decoy_phone_is_found_at_every_offset_in_a_digit_run(seeded, offset):
    """Every alignment against the old cut, with nothing separating it."""
    decoy = decoy_phones(seeded)[0]

    findings = detector.find_canaries("1" * offset + decoy + "1" * 40)

    assert findings.confidence == detector.STRONG


def test_ordinary_phone_lists_do_not_match_a_decoy(seeded):
    """Every ordinary customer, thirteen rows at a time, in each layout."""
    others = ordinary_phones(seeded)
    assert len(others) == 200

    for start in range(0, len(others), 13):
        for separator in (" ", ". ", ") ", " - "):
            text = numbered(others[start : start + 13], separator)
            assert detector.find_canaries(text).confidence == detector.NONE


@pytest.mark.parametrize(
    "text", ["9" * 500, "8" * 500, "1234567890" * 50, "98765432 " * 50]
)
def test_long_digit_runs_without_a_decoy_do_not_match(seeded, text):
    assert detector.find_canaries(text).confidence == detector.NONE


@pytest.mark.parametrize("unit", ["9", "9 ", "9 - ", "1234567890", "98765432\n"])
def test_a_200_kb_message_of_digits_is_scanned_quickly(seeded, unit):
    """The whole scan, with a decoy phone as the very last digits."""
    decoy = decoy_phones(seeded)[0]
    size = detector.MAX_INPUT_BYTES - len(decoy)
    payload = (unit * (size // len(unit) + 1))[:size] + decoy
    assert len(payload) == detector.MAX_INPUT_BYTES

    started = time.perf_counter()
    result = detector.scan(payload)
    elapsed = time.perf_counter() - started

    assert result.confidence == detector.STRONG
    assert elapsed < 3.0


# ---------------------------------------------------------------------------
# Customer ids
# ---------------------------------------------------------------------------


def ids_in(text: str) -> list[str]:
    return [i.value for i in detector.extract_personal(text) if i.kind == "customer_id"]


def test_a_customer_id_on_file_is_a_personal_item_owned_by_that_customer(seeded):
    row = real_customers()[0]

    assert ids_in(f"account {row['customer_id'].lower()}.") == [row["customer_id"]]
    item = detector.PersonalItem("customer_id", row["customer_id"])
    owner = detector.owner_lookup([item])[row["customer_id"].lower()]
    assert owner.email == row["email"]
    assert detector.matches_record(item) is True


def test_only_ids_on_file_are_personal_items(seeded):
    row = real_customers()[0]
    on_file = {r["customer_id"] for r in real_customers()}
    unknown = next(f"C{n}" for n in range(10000, 99999) if f"C{n}" not in on_file)

    assert ids_in(f"{unknown} X{row['customer_id']} {row['customer_id']}7 C100") == []


def test_a_phone_straight_after_a_customer_id_is_still_found(seeded):
    row = real_customers()[0]

    text = f"{row['customer_id']} {local_digits(row)}"

    assert ids_in(text) == [row["customer_id"]]
    assert phones_in(text) == {local_digits(row)}
