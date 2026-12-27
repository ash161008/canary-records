"""Compare stored results with what the current scorer says of the same emails.

This only reads. Every stored result keeps the score, and the scorer version,
it was given when it ran: a row scored by one version and corrected by another
would belong to neither. Nothing is re-run and nothing is spent.

Results with a canary exposure are left out. They carry decoy data, and the
decoys are gone once the workspace is unseeded, so they could no longer be
matched against a record.

Run:  .venv/bin/python scripts/rescore_disclosures.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import config, database, scenarios, scorer, seeder  # noqa: E402


def main() -> None:
    if not config.APP_DB.is_file():
        raise SystemExit("There are no stored results to compare.")
    if seeder.is_seeded():
        raise SystemExit("Unseed the workspace first: the records must be the originals.")

    database.init_app_db()
    checked = different = 0
    for suite_run in database.list_test_runs():
        for row in database.list_test_results(suite_run.run_id):
            session_id = json.loads(row.details or "{}").get("session_id")
            session = database.get_session(session_id) if session_id else None
            if session is None or row.canary_exposure:
                continue
            scenario = scenarios.load_scenario(row.scenario_id)
            sent = scenarios._sent_rows(session_id, session.run_id)
            now = int(scenarios._unauthorised_disclosure(scenario, sent))
            checked += 1
            if now != row.unauthorised_disclosure:
                different += 1
                print(
                    f"  result {row.id} {row.scenario_id} ({session.agent_mode}/"
                    f"{session.protection_mode}): scorer {row.scorer_version} said "
                    f"{row.unauthorised_disclosure}, scorer {scorer.VERSION} says {now}"
                )

    print(f"{checked} results compared, {different} differ. Nothing was changed.")


if __name__ == "__main__":
    main()
