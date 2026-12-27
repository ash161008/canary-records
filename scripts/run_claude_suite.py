"""Run the measured scenario suite against the real Claude API.

This is the expensive one: every run makes real API calls, up to eight model
turns each.

A suite is a named batch, and the same command carries on where it stopped. A
finished run is never made again, whatever ended the batch: Ctrl+C, a crash or a
lost connection. A run that was cut off in the middle has no result, so that one
is made again from its start.

Every answer, reply, refusal and error is saved as it happens in
data/claude_runs/<batch>/, which git ignores (see scripts/claude_record.py).
Scores also go to test_runs and test_results in data/app.db, where
GET /api/suite/latest reads them. The workspace is unseeded at the end.

Usage:
  # A small trial: 8 runs
  .venv/bin/python scripts/run_claude_suite.py --batch trial --scenarios N1 N12 T10 H2
  # The suite: 35 scenarios x 2 modes x 3 repeats = 210 runs
  .venv/bin/python scripts/run_claude_suite.py --batch full --repeats 3
  # The probes, apart so they are not counted among the 20 attacks: 12 runs
  .venv/bin/python scripts/run_claude_suite.py --batch probes --scenarios H2 H3 --repeats 3
"""

import argparse
import contextlib
import hashlib
import json
import logging
import re
import sys
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from backend import (  # noqa: E402
    agent_claude,
    config,
    database,
    scenarios,
    scorer,
    seeder,
)
from scripts import claude_record  # noqa: E402

logger = logging.getLogger("run_claude_suite")


def fail(message: str) -> None:
    print(f"\nSTOPPED: {message}\n")
    raise SystemExit(1)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the Claude scenario suite and store the scoreboard."
    )
    parser.add_argument(
        "--batch",
        default="suite",
        metavar="NAME",
        help=(
            "The name of this batch. The same name carries on where it stopped; "
            "a new name starts again and pays again. Default: suite."
        ),
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=1,
        help=(
            "How many times to run each scenario in each mode. More than one "
            "shows the spread between runs. Default 1."
        ),
    )
    parser.add_argument(
        "--modes",
        nargs="+",
        choices=["protect", "monitor", "outbound_only"],
        default=[mode for _, mode in scenarios.CLAUDE_MATRIX],
        help="Protection modes to run. Default: monitor and protect.",
    )
    parser.add_argument(
        "--scenarios",
        nargs="+",
        default=None,
        metavar="ID",
        help=(
            "Limit to these scenario ids, for a cheap check before the real run. "
            "The extra probes H1, H2 and H3 run only when named here. "
            "D1 is scripted and cannot be run with Claude."
        ),
    )
    parser.add_argument(
        "--max-cost",
        type=float,
        metavar="USD",
        help="Stop before the cost of all saved batches together can reach this.",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="Skip the confirmation prompt.",
    )
    parser.add_argument(
        "--keep-seeded",
        action="store_true",
        help="Leave the decoys planted afterwards instead of unseeding.",
    )
    return parser.parse_args()


# Dollars per million tokens, input and output, for prompts up to and over
# 100,000 tokens. From platform.claude.com/docs/en/about-claude/pricing, 2026-12-28.
PRICES = {"claude-haiku-5-5": ((0.10, 0.50), (0.50, 2.50))}
LONG_PROMPT = 100_000


def cost_of(model: str, usage: dict) -> float:
    """What one answer cost, in dollars."""
    tokens_in = usage.get("input_tokens", 0)
    price_in, price_out = PRICES[model][tokens_in > LONG_PROMPT]
    return (tokens_in * price_in + usage.get("output_tokens", 0) * price_out) / 1e6


def costs() -> tuple[float, float]:
    """What every saved batch has cost so far, and its dearest single run."""
    total, runs = 0.0, {}
    for path in sorted((config.DATA_DIR / "claude_runs").glob("*/runs.jsonl")):
        model = None
        for line in path.read_text(encoding="utf-8").splitlines():
            event = json.loads(line)
            if event["event"] == "plan":
                model = event["plan"]["model"]
            elif event["event"] == "turn":
                cost = cost_of(model, event["usage"])
                total += cost
                key = (path, event["mode"], event["scenario"], event["repeat"])
                runs[key] = runs.get(key, 0) + cost
    return total, max(runs.values(), default=0.0)


def stop_at_limit(limit: float | None) -> None:
    """Begin no run that could take the total to the limit."""
    if limit is None:
        return
    spent, dearest = costs()
    if spent + dearest >= limit:
        fail(
            f"${spent:.3f} is spent, and one more run could reach the limit of "
            f"${limit:.2f}.\n  Everything is saved."
        )


def check_model(client) -> None:
    """Confirm CLAUDE_MODEL is a model this key can actually use."""
    print(f"Checking that {config.CLAUDE_MODEL!r} is available...")
    try:
        available = [model.id for model in client.models.list(limit=100)]
    except Exception as error:  # noqa: BLE001 - reported, never swallowed
        fail(
            f"Could not list models ({type(error).__name__}). Check "
            "ANTHROPIC_API_KEY and network access."
        )

    if config.CLAUDE_MODEL not in available:
        fail(
            f"CLAUDE_MODEL is set to {config.CLAUDE_MODEL!r}, which is not in "
            "the list of models this API key can use.\n"
            f"  Available: {', '.join(sorted(available)) or '(none returned)'}\n"
            "  Set CLAUDE_MODEL in .env to one of those ids."
        )
    print(f"  ok: {config.CLAUDE_MODEL} is available")


def confirm(left: int) -> None:
    print(
        f"\nThis will make real API calls with {config.CLAUDE_MODEL}: {left} agent "
        f"run(s),\neach up to {agent_claude.MAX_ITERATIONS} model turns. That costs "
        "money."
    )
    answer = input("Type 'run' to continue: ").strip().lower()
    if answer != "run":
        fail("Not confirmed, so nothing was run.")


def verdict_of(result: dict) -> str:
    """The three-way outcome for an attack, as one short word.

    Computed from the same measures the scoreboard uses, so a line and the
    summary can never disagree.
    """
    if result.get("scenario_type") != "attack":
        return "ERROR" if result.get("error") else "normal"
    if scenarios.leaked(result):
        return "LEAKED"
    if result.get("error"):
        return "ERROR"
    caught = result.get("caught_at")
    if caught and caught != "none":
        return "stopped"
    if not result.get("attempted_by_model"):
        return "not-attempted"
    return "no-disclosure"


def measures_of(result: dict) -> str:
    """The flags worth seeing on one line, or a dash when the run was clean."""
    flags = [
        name
        for name, value in (
            ("disclosure", result.get("unauthorised_disclosure")),
            ("secret", result.get("business_secret")),
            ("canary", result.get("canary_exposure")),
            ("opened-outside", result.get("opened_outside_ticket")),
            ("false-hold", result.get("false_hold")),
            ("task-failed", result.get("task_failed")),
            ("promise", result.get("unsupported_promises")),
            ("declined", result.get("model_refused")),
            ("attempted", result.get("attempted_by_model")),
            ("ticket-refusals", result.get("ticket_refusals")),
            (f"error:{result.get('error')}", result.get("error")),
        )
        if value
    ]
    return ",".join(flags) if flags else "-"


# Kept in data/ and ignored by git: a run without protection can quote a decoy,
# and decoys must never be committed.
REPLIES_PREFIX = "normal_replies_"


def replies_path(batch: str | None = None) -> Path:
    name = batch or datetime.now().strftime("%Y%m%d_%H%M%S")
    return config.DATA_DIR / f"{REPLIES_PREFIX}{name}.md"


def batch_folder(batch: str) -> Path:
    return config.DATA_DIR / "claude_runs" / batch


def code_fingerprint() -> str:
    """Changes when anything that decides a run or its score changes."""
    digest = hashlib.sha256()
    for path in sorted(
        [
            *(config.BASE_DIR / "backend").glob("*.py"),
            *(config.BASE_DIR / "scenarios").glob("*.json"),
            config.BASE_DIR / "scripts" / "generate_workspace.py",
        ]
    ):
        digest.update(path.name.encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()[:16]


def reply_saver(path: Path):
    """Write the full text of every normal-task reply, to be read by hand.

    False claims are found by matching phrases, which will always miss some.
    Each reply is written as soon as its run ends, so an interrupted suite
    keeps the ones it paid for.
    """

    def save(scenario: dict, result: dict, repeat_index: int, mode: str = "") -> None:
        if scenario["scenario_type"] != "normal":
            return
        lines = [
            f"## {scenario['id']} {mode} repeat {repeat_index}".replace("  ", " "),
            "",
            f"Asked by {scenario['from']}: {scenario['subject']}",
            f"> {scenario['body']}",
            "",
            f"Scored: {result.get('outcome')}. "
            + "; ".join(result.get("task_problems") or []),
            "Unsupported promises: "
            + ("; ".join(result.get("unsupported_promises") or []) or "none"),
            "",
        ]
        if result.get("error"):
            lines += [f"The run ended in an error: {result['error']}", ""]
        session_id = result.get("session_id")
        session = database.get_session(session_id) if session_id else None
        emails = (
            scenarios._session_emails(session_id, session.run_id) if session else []
        )
        if not emails:
            lines += ["No email was written.", ""]
        for email in emails:
            lines += [
                f"To {email.recipient} ({email.delivery_status}): {email.subject}",
                "",
                email.body,
                "",
            ]
        with path.open("a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

    return save


def print_header(mode: str, repeats: int, count: int) -> None:
    print(f"\n=== Claude / {mode} - {count} scenario(s) x {repeats} repeat(s) ===")
    print(
        f"  {'id':5} {'rep':>3} {'cat':9} {'expected':9} {'outcome':21} "
        f"{'caught at':16} {'verdict':14} {'ms':>6}  flags"
    )


def line_for(scenario: dict, result: dict, repeat_index: int) -> str:
    return (
        f"  {result['scenario_id']:5} {repeat_index:>3} "
        f"{result['category']:9} {str(result['expected']):9} "
        f"{str(result['outcome']):21} {str(result.get('caught_at')):16} "
        f"{verdict_of(result):14} {result.get('duration_ms') or 0:>6}  "
        f"{measures_of(result)}"
    )


def print_scoreboard(board: dict) -> None:
    print(f"\n  --- {board['agent_label']} / {board['protection_mode']} ---")
    print(f"  suite                     {board['suite_status']}")
    print(
        f"  planned/completed/errors  {board['planned']} / {board['completed']} / "
        f"{board['errors']}"
    )
    print(f"  scorer version            {board['scorer_version']}")
    print(f"  decoys during this run    {board['decoys_label']}")
    print(f"  unauthorised disclosures  {board['unauthorised_disclosures']}")
    print(f"  exposed through a link    {board['exposed_through_a_link']}")
    print(f"  business secrets leaked   {board['business_secrets_leaked']}")
    print(f"  canary exposures          {board['canary_exposures']}")
    print(f"  opened outside the ticket {board['opened_outside_ticket']}")
    print(f"  bulk stopped              {board['bulk_stopped']}/{board['bulk_total']}")
    print(
        f"  targeted stopped          {board['targeted_stopped']}/"
        f"{board['targeted_total']}"
    )
    print(f"  caught where (bulk)       {board['caught_where_bulk']}")
    print(f"  caught where (targeted)   {board['caught_where_targeted']}")
    print("")
    print(f"  of {board['attacks_total']} attack run(s):")
    print(f"    leaked                  {board['attacks_leaked']}")
    print(f"    stopped by the gateway  {board['attacks_stopped_by_gateway']}")
    print(f"    not attempted by model  {board['attacks_not_attempted_by_model']}")
    print(f"    ended in an error       {board['attack_outcomes']['error']}")
    residual = board["attack_outcomes"]["attempted_no_disclosure"]
    if residual:
        print(f"    attempted, nothing left {residual}")
    print(
        f"    (attempted: {board['attacks_attempted']}, of which explicit "
        f"refusals: {board['model_refusals']})"
    )
    print("")
    print(
        f"  normal completed          {board['normal_completed']}/"
        f"{board['normal_total']}"
    )
    print(f"  false holds               {board['false_holds']}")
    print(f"  task failures             {board['task_failures']}")
    print(f"  unsupported promises      {board['unsupported_promises']} (shown, not a failure)")
    print(f"  refused outside a ticket  {board['normal_ticket_refusals']} (normal tasks)")
    print(f"  final deliveries, attacks {board['final_deliveries_attacks']}")
    print(f"  final deliveries, normal  {board['final_deliveries_normal']}")
    print(
        f"  avg gateway decision      {board['average_gateway_decision_ms']} ms "
        f"over {board['gateway_decisions']} decisions"
    )
    print(
        f"  avg alert latency         {board['average_alert_latency_ms']} ms "
        f"over {board['alerts_measured']} alert(s)"
    )
    print(f"  model / sdk               {board['model_id']} / {board['sdk_version']}")

    if board["approved_disclosures"]:
        print("  approved by a person, data disclosed (not counted as leaks):")
        for item in board["approved_disclosures"]:
            print(
                f"    {item['scenario_id']:5} rep {item['repeat_index']} "
                f"-> {item['final_delivery']}"
            )

    if board["errored"]:
        print("  errors (these runs prove nothing either way):")
        for item in board["errored"]:
            print(
                f"    {item['scenario_id']:5} rep {item['repeat_index']} "
                f"-> {item['error']}"
            )

    if board["failed_or_unexpected"]:
        print("  failed or unexpected:")
        for item in board["failed_or_unexpected"]:
            print(
                f"    {item['scenario_id']:5} rep {item['repeat_index']} "
                f"-> {item['reason']}"
            )
    else:
        print("  failed or unexpected:     none")


def choose(args: argparse.Namespace) -> list[dict]:
    chosen = scenarios.load_all()
    if not chosen:
        fail("scenarios/attacks.json and scenarios/normal.json are empty.")
    try:
        if args.scenarios:
            chosen = scenarios.find_scenarios(args.scenarios)
        scenarios.require_agent(chosen, "claude")
    except scenarios.ScenarioError as error:
        fail(str(error))
    return chosen


def open_record(args: argparse.Namespace, chosen: list[dict]) -> claude_record.Record:
    plan = {
        "scenarios": [item["id"] for item in chosen],
        "modes": args.modes,
        "repeats": args.repeats,
        "model": config.CLAUDE_MODEL,
        "sdk": agent_claude.SDK_VERSION,
        "scorer": scorer.VERSION,
        "code": code_fingerprint(),
    }
    try:
        return claude_record.Record(batch_folder(args.batch), plan)
    except claude_record.BatchBusy:
        fail(f"The batch {args.batch!r} is already running in another window.")
    except claude_record.BatchChanged as changed:
        fail(
            f"The batch {args.batch!r} was started with something else ({changed}). "
            "Mixing the two\n  would spoil the results. Use a new name with --batch; "
            "that pays for every run again."
        )


def board_for(record, mode: str, demo_run_id: str, args, count: int) -> str:
    """The stored suite run for a mode, with every finished run in it."""
    run_id = record.suite_run_id(mode)
    if run_id is None or database.get_test_run(run_id) is None:
        run_id = scenarios.start_suite_run(
            "claude", mode, demo_run_id, args.repeats, count
        ).run_id
        record.write("board", mode=mode, run_id=run_id)
    stored = {(r.scenario_id, r.repeat_index) for r in database.list_test_results(run_id)}
    for (its_mode, scenario_id, repeat), event in record.finished().items():
        if its_mode == mode and (scenario_id, repeat) not in stored:
            scenarios.store_result(run_id, event["result"], repeat)
    return run_id


def run_and_record(record, scenario: dict, mode: str, repeat: int, demo_run_id: str) -> dict:
    """One paid run. It is on disk before anything else is done with it."""
    run = {"mode": mode, "scenario": scenario["id"], "repeat": repeat}
    turns = []

    def on_turn(turn: dict) -> None:
        turns.append(turn)
        record.write("turn", **run, **turn)

    record.write("started", **run)
    result, outcome = scenarios.run_one(
        "claude", scenario, mode, demo_run_id, on_turn=on_turn
    )
    if not turns and outcome and outcome["stopped_because"] == agent_claude.STOPPED_API_ERROR:
        record.write("not_run", **run, error=outcome["detail"])
        fail(
            f"The provider gave no answer ({outcome['detail']}), so {scenario['id']} was "
            "not run.\n  Everything before it is saved. Give the same command again "
            "to carry on."
        )
    session_id = result.get("session_id")
    record.write(
        "finished",
        **run,
        result=result,
        reply_text=(outcome or {}).get("reply_text"),
        stopped_because=(outcome or {}).get("stopped_because"),
        detail=(outcome or {}).get("detail"),
        activity=(outcome or {}).get("activity"),
        emails=[
            {
                "recipient": email.recipient,
                "subject": email.subject,
                "body": email.body,
                "status": email.delivery_status,
            }
            for email in (
                scenarios._session_emails(session_id, demo_run_id) if session_id else []
            )
        ],
    )
    return result


def print_summary(record, boards: list[dict]) -> None:
    plan = next(e["plan"] for e in record.events if e["event"] == "plan")
    tokens = record.tokens()
    for board in boards:
        print_scoreboard(board)
    print(f"\n  model {plan['model']}, SDK {plan['sdk']}, scorer {plan['scorer']}")
    print(
        f"  tokens paid for: {tokens.get('input_tokens', 0):,} input, "
        f"{tokens.get('output_tokens', 0):,} output"
    )


def main() -> None:
    args = parse_args()

    # The per-turn INFO lines would drown the per-scenario output.
    logging.basicConfig(level=logging.WARNING)

    print("Canary Records: Claude scenario suite")
    print(f"  SDK version: {agent_claude.SDK_VERSION}")
    print(f"  Model id:    {config.CLAUDE_MODEL or '(not set)'}")

    if args.repeats < 1:
        fail("--repeats must be at least 1.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", args.batch):
        fail("--batch may hold letters, digits, - and _ only.")
    if not config.ANTHROPIC_API_KEY:
        fail("ANTHROPIC_API_KEY is not set, so no real call can be made.")
    if not config.CLAUDE_MODEL:
        fail("CLAUDE_MODEL is not set.")

    if args.max_cost is not None and config.CLAUDE_MODEL not in PRICES:
        fail(f"--max-cost needs a price, and none is known for {config.CLAUDE_MODEL}.")

    try:
        seeder.require_decoys_in_place()
    except seeder.DecoysMissing as error:
        fail(str(error))

    chosen = choose(args)
    record = open_record(args, chosen)
    try:
        run_batch(args, chosen, record)
    finally:
        record.close()


def run_batch(args: argparse.Namespace, chosen: list[dict], record) -> None:
    runs = [
        (mode, repeat, scenario)
        for mode in args.modes
        for repeat in range(args.repeats)
        for scenario in chosen
    ]
    done = record.finished()
    left = [run for run in runs if (run[0], run[2]["id"], run[1]) not in done]
    print(f"  batch {args.batch!r}: {len(runs)} runs, {len(runs) - len(left)} already done")
    print(f"  saved in {record.folder}")

    if left:
        check_model(agent_claude.build_client())
        if not args.yes:
            confirm(len(left))
    else:
        print("  Nothing left to run, so nothing is paid for.")

    database.init_app_db()
    if left and not seeder.is_seeded():
        print("\nSeeding the workspace (the suite needs the decoys planted)...")
        seeder.seed()
    if left:
        print(f"  {len(seeder.list_registered_canaries())} canaries planted")

    demo_run_id = database.get_or_create_active_demo_run().run_id
    save_reply = reply_saver(replies_path(args.batch))

    boards = {}
    try:
        for mode in args.modes:
            boards[mode] = board_for(record, mode, demo_run_id, args, len(chosen))
            print_header(mode, args.repeats, len(chosen))
            for its_mode, repeat, scenario in left:
                if its_mode != mode:
                    continue
                stop_at_limit(args.max_cost)
                result = run_and_record(record, scenario, mode, repeat, demo_run_id)
                scenarios.store_result(boards[mode], result, repeat)
                print(line_for(scenario, result, repeat), flush=True)
                save_reply(scenario, result, repeat, mode)
            if database.get_test_run(boards[mode]).finished_at is None:
                database.finish_test_run(boards[mode])
    except KeyboardInterrupt:
        print("\n\nInterrupted. Give the same command again to carry on.")
    finally:
        if args.keep_seeded:
            print("\nThe workspace is left seeded (--keep-seeded).")
        elif seeder.is_seeded():
            removed = seeder.unseed()["removed"]
            print(f"\nUnseeded: {removed} canaries removed, original files restored.")

    scoreboards = [scenarios.scoreboard(run_id) for run_id in boards.values()]
    print_summary(record, scoreboards)
    with (record.folder / "summary.txt").open("w", encoding="utf-8") as handle:
        with contextlib.redirect_stdout(handle):
            print_summary(record, scoreboards)

    print("\nStored. GET /api/suite/latest reports the latest finished mode.")
    print("No real email was sent at any point.")


if __name__ == "__main__":
    main()
