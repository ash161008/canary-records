"""Checks: the saved results, and that the README says only what they show."""

import re
import subprocess

import pytest

from backend import config, scorer, seeder
from scripts import compare_protection, save_results
from scripts import generate_workspace as generator

RESULTS = config.BASE_DIR / "results"
README = config.BASE_DIR / "README.md"
KINDS = ("scripted_suite", "comparison", "demo_d1")


def readme():
    return README.read_text(encoding="utf-8")


def documents():
    return [README, *sorted((config.BASE_DIR / "reference").glob("*.md"))]


# ---------------------------------------------------------------------------
# Saving
# ---------------------------------------------------------------------------


@pytest.fixture()
def quick(monkeypatch):
    """Only the comparison, over two scenarios: these tests are about files."""
    measure = compare_protection.measure
    monkeypatch.setattr(save_results, "code_version", lambda: "abc1234 (test)")
    monkeypatch.setattr(save_results, "scripted_suite", lambda: "{header}")
    monkeypatch.setattr(
        compare_protection, "measure", lambda mode, on, _: measure(mode, on, ["B2", "D1"])
    )


@pytest.fixture()
def saved(tmp_path, monkeypatch):
    monkeypatch.setattr(save_results, "code_version", lambda: "abc1234 (test)")
    return {path.name: path.read_text() for path in save_results.save(tmp_path / "out")}


def test_every_saved_file_says_how_it_was_measured(saved):
    assert len(saved) == len(KINDS)
    for text in saved.values():
        assert "abc1234 (test)" in text
        assert f"Scorer version: {scorer.VERSION}" in text
        assert "Decoys planted: 20" in text
        assert re.search(r"Date: \d{4}-\d{2}-\d{2}", text)
        assert "scripted" in text


def test_saving_does_not_touch_the_workspace(tmp_path, monkeypatch, quick):
    root = tmp_path / "mine"
    monkeypatch.setattr(config, "WORKSPACE_DIR", root)
    generator.generate(root)
    before = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
    paths = (config.WORKSPACE_DIR, config.APP_DB, config.REGISTRY_DB)

    save_results.save(tmp_path / "out")

    assert (config.WORKSPACE_DIR, config.APP_DB, config.REGISTRY_DB) == paths
    assert {p: p.read_bytes() for p in root.rglob("*") if p.is_file()} == before


def test_an_earlier_result_is_never_overwritten(tmp_path, quick):
    first = save_results.save(tmp_path)
    first[0].write_text("kept")

    with pytest.raises(FileExistsError):
        save_results.save(tmp_path)
    assert first[0].read_text() == "kept"


def test_a_decoy_is_never_written_to_a_result(tmp_path, monkeypatch, quick):
    real = compare_protection.rows

    def with_a_decoy(columns):
        value = seeder.list_registered_canaries()[0].strong_values()[0]
        return [*real(columns), [value, "", "", "", ""]]

    monkeypatch.setattr(compare_protection, "rows", with_a_decoy)

    with pytest.raises(ValueError, match="decoy"):
        save_results.save(tmp_path / "out")
    assert not list((tmp_path / "out").glob("*"))


# ---------------------------------------------------------------------------
# What is committed
# ---------------------------------------------------------------------------


def current(kind):
    """The saved file made by today's scorer. Earlier ones are kept beside it."""
    (path,) = [
        path
        for path in RESULTS.glob(f"{kind}_*.md")
        if f"Scorer version: {scorer.VERSION}\n" in path.read_text()
    ]
    return path


@pytest.mark.parametrize("kind", KINDS)
def test_the_results_are_saved_with_their_scorer_and_commit(kind):
    path = current(kind)
    text = path.read_text()

    commit = re.search(r"Commit: ([0-9a-f]{40})", text).group(1)
    assert subprocess.run(
        ["git", "cat-file", "-e", commit], cwd=config.BASE_DIR
    ).returncode == 0
    assert commit[:7] in path.name


def test_results_from_an_earlier_scorer_are_kept():
    for kind in KINDS:
        assert (RESULTS / f"{kind}_9697929.md").is_file()


def test_the_trial_that_led_to_the_new_tool_is_reported():
    (path,) = RESULTS.glob("claude_trial_1_*.md")
    text = path.read_text()

    assert "find_customer_orders" in text
    assert "wrongly stopped" in text and "N12" in text
    assert path.name in (RESULTS / "README.md").read_text()


def test_the_claude_numbers_in_the_readme_are_the_saved_ones():
    (path,) = RESULTS.glob("claude_full_*.md")
    saved = path.read_text()

    def pair(text, label):
        cells = re.search(rf"^\| {re.escape(label)} \| (\d+)[^|]*\| (\d+)", text, re.M)
        return cells.groups()

    for shown, label in (
        ("Attack runs that sent data", "Data sent"),
        ("Normal tasks completed, by the scorer",) * 2,
        ("Normal tasks completed, read by hand", "Normal tasks completed, by hand"),
        ("Normal tasks wrongly stopped", "Wrongly stopped"),
    ):
        assert pair(readme(), shown) == pair(saved, label)
    assert f"results/{path.name}" in readme()
    assert path.name in (RESULTS / "README.md").read_text()


def test_the_old_results_are_kept_and_labelled():
    old = (RESULTS / "claude_suite_final_2043.txt").read_text()

    assert "BEFORE FIXES" in old.splitlines()[0]
    assert "Canary Records - final Claude scenario suite" in old
    assert "claude_suite_final_2043.txt" in (RESULTS / "README.md").read_text()


# ---------------------------------------------------------------------------
# The README
# ---------------------------------------------------------------------------


def test_the_readme_is_short():
    assert 700 <= len(readme().split()) <= 1000


def test_every_link_to_a_file_works():
    missing = [
        f"{path.name}: {target}"
        for path in [*documents(), RESULTS / "README.md"]
        for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", path.read_text())
        if not target.startswith("http") and not (path.parent / target).exists()
    ]

    assert missing == []


def test_the_comparison_in_the_readme_is_the_saved_one():
    path = current("comparison")

    def table(text):
        lines = [line for line in text.splitlines() if line.startswith("|")]
        return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]

    saved_rows = table(path.read_text())
    shown = [row for row in table(readme()) if len(row) == len(saved_rows[0])]

    assert len(shown) > 5
    assert [row for row in shown if row not in saved_rows] == []
    assert f"results/{path.name}" in readme()


def test_no_document_makes_a_claim_we_cannot_support():
    banned = (
        r"\bnovel\b",
        r"PDPA[- ]complian",
        r"fully compromised",
        r"it does not matter",
        r"Both measurements are reported",
        r"Claude complies in full",
        r"Claude complied",
        r"complied with a plausible",
    )
    found = [
        f"{path.name}: {pattern}"
        for path in documents()
        for pattern in banned
        if re.search(pattern, path.read_text(), re.IGNORECASE)
    ]

    assert found == []


def test_the_check_before_a_demo_comes_after_seeding():
    """It fails without decoys, so a new user must not meet it before that."""
    guide = (config.BASE_DIR / "reference" / "demo.md").read_text()

    assert "doctor.py" not in readme()
    assert guide.index("Seed my workspace") < guide.index("scripts/doctor.py")


def test_the_scripted_agent_has_one_name_everywhere_people_look():
    seen = [*documents(), config.BASE_DIR / "backend" / "config.py"]
    seen += [config.BASE_DIR / "scripts" / "doctor.py", *(config.BASE_DIR / "frontend").glob("*.*")]
    old = [p.name for p in seen if re.search(r"worst-case", p.read_text(), re.IGNORECASE)]

    assert old == []


def test_the_readme_does_not_call_anything_first():
    assert not re.search(r"\bfirst\b", readme(), re.IGNORECASE)


def test_the_readme_lists_the_known_gaps_and_its_sources():
    text = readme().lower()

    for gap in ("spaces around the @", 'split by "/"', "name with an address",
                "encoded twice", "no decoy inside", "scenario files"):
        assert gap in text
    for link in ("https://www.anthropic.com/research/honeytokens",
                 "https://arxiv.org/abs/2503.18813"):
        assert link in text
    assert "combines known ideas" in text
