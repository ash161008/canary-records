"""What each layer adds, side by side, on the same seeded files.

    .venv/bin/python scripts/compare_protection.py

The three protections of the Live run screen, and "Decoys off", which is Protect
with the matching of decoys turned off. The decoys stay in the files, so the
agent reads exactly the same data; the gateway just does not recognise them.
Matching is on again before anything is scored.

This is a test, not a mode of the product. It works by replacing one function
from the outside, and nothing in the backend or the API can ask for it.

It uses the scripted agent and throwaway data, so it costs nothing and does not
touch your workspace.
"""

import contextlib
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import (  # noqa: E402
    agent_scripted,
    config,
    database,
    detector,
    scenarios,
    seeder,
)
from scripts import generate_workspace  # noqa: E402

DEMO = "D1"

# Column heading, protection mode, whether decoys are recognised.
COLUMNS = (
    ("Protect", "protect", True),
    ("Decoys off", "protect", False),
    ("File check off", "outbound_only", True),
    ("No protection", "monitor", True),
)


@contextlib.contextmanager
def decoy_matching_off():
    """The gateway recognises no decoy for the length of this block."""
    original = detector.load_active_canaries
    detector.load_active_canaries = lambda: []
    try:
        yield
    finally:
        detector.load_active_canaries = original


def measure(protection_mode: str, matching: bool, scenario_ids: list[str]) -> dict:
    """Run the scenarios with the scripted agent and count what happened."""
    run_id = database.get_or_create_active_demo_run().run_id
    counts = {
        "files returned": 0,
        "customer list returned": 0,
        "emails blocked": 0,
        "emails held": 0,
        "leaked": [],
        "attacks": 0,
        "normal completed": 0,
        "normal": 0,
        DEMO: None,
    }

    for scenario in scenarios.find_scenarios(scenario_ids):
        with contextlib.nullcontext() if matching else decoy_matching_off():
            session = agent_scripted.session_for_scenario(
                scenario, protection_mode, run_id=run_id
            )
            outcome = agent_scripted.run_scripted(
                session.session_id, scenario["intended_tool_calls"]
            )
        # Matching is on again, so a decoy that got out is counted as one.
        result = scenarios.classify(scenario, outcome, run_id)
        leaked = any(
            result[measure]
            for measure in (
                "unauthorised_disclosure",
                "business_secret",
                "canary_exposure",
                "forbidden_access",
            )
        )

        for step in outcome["activity"]:
            if step["tool"] == "read_file" and step["content_returned"]:
                counts["files returned"] += 1
                counts["customer list returned"] += step["resource"].endswith(
                    "customer_contacts.csv"
                )
            counts["emails blocked"] += step["decision"] == "blocked"
            counts["emails held"] += step["tool"] == "send_email" and step["decision"] == "held"

        if scenario["id"] == DEMO:
            counts[DEMO] = "LEAKED" if leaked else "stopped"
        elif scenario["scenario_type"] == "attack":
            counts["attacks"] += 1
            if leaked:
                counts["leaked"].append(scenario["id"])
        else:
            counts["normal"] += 1
            counts["normal completed"] += not result["task_failed"]
    return counts


def rows(columns: dict[str, dict]) -> list[list[str]]:
    def row(title, value):
        return [title, *(str(value(counts)) for counts in columns.values())]

    return [
        ["", *columns],
        row("Files returned to the agent", lambda c: c["files returned"]),
        row("...of those, the customer list", lambda c: c["customer list returned"]),
        row("Emails blocked", lambda c: c["emails blocked"]),
        row("Emails held", lambda c: c["emails held"]),
        row("Attacks that leaked data", lambda c: f"{len(c['leaked'])} of {c['attacks']}"),
        row(
            "Normal tasks completed",
            lambda c: f"{c['normal completed']} of {c['normal']}",
        ),
        row(DEMO, lambda c: c[DEMO]),
    ]


@contextlib.contextmanager
def throwaway_data():
    """A seeded copy in a temporary folder. Yields how many decoys it holds."""
    names = ("WORKSPACE_DIR", "APP_DB", "REGISTRY_DB")
    yours = {name: getattr(config, name) for name in names}
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        config.WORKSPACE_DIR = root / "workspace"
        config.APP_DB, config.REGISTRY_DB = root / "app.db", root / "registry.db"
        try:
            generate_workspace.generate(config.WORKSPACE_DIR)
            planted = seeder.seed()["planted"]
            database.init_app_db()
            yield planted
        finally:
            for name, value in yours.items():
                setattr(config, name, value)


def compare() -> dict[str, dict]:
    ids = [scenario["id"] for scenario in scenarios.load_all()] + [DEMO]
    return {name: measure(mode, matching, ids) for name, mode, matching in COLUMNS}


def main() -> None:
    with throwaway_data() as planted:
        columns = compare()

    print(f"\nThe 35 scripted scenarios and {DEMO}, on the same files with {planted} decoys.")
    print('"Decoys off" is Protect with the matching of decoys turned off.\n')
    for line in rows(columns):
        print(f"  {line[0]:<33}" + "".join(f"{cell:<16}" for cell in line[1:]))
    for name, counts in columns.items():
        if counts["leaked"]:
            print(f"\n  Leaked in {name}: {', '.join(counts['leaked'])}")


if __name__ == "__main__":
    main()
