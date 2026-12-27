"""Checks: the Claude suite can stop and carry on without paying twice.

Every client here is a fake. Nothing in this file contacts the provider.
"""

import json
import os
import subprocess
import sys
import textwrap
from types import SimpleNamespace

import anthropic
import httpx2
import pytest

from backend import agent_claude, config, database, seeder
from scripts import generate_workspace as generator
from scripts import run_claude_suite
from tests.test_agent_claude import FakeClient, FakeResponse, FakeTextBlock, tool_use


def answer(text="Done.", stop="end_turn", blocks=(), **extra):
    response = FakeResponse(stop, [*blocks, FakeTextBlock(text)] if text else list(blocks))
    response.usage = SimpleNamespace(input_tokens=1000, output_tokens=50)
    for name, value in extra.items():
        setattr(response, name, value)
    return response


def provider_error(kind=anthropic.RateLimitError, status=429):
    request = httpx2.Request("POST", "https://example.test")
    return kind("no", response=httpx2.Response(status, request=request), body=None)


class Script(FakeClient):
    """Answers in order. An exception in the list is raised instead."""

    def __init__(self, *steps):
        super().__init__()
        self.steps, self.calls = list(steps), 0
        self.messages = SimpleNamespace(create=self.create)
        self.models = SimpleNamespace(
            list=lambda limit: [SimpleNamespace(id=config.CLAUDE_MODEL)]
        )

    def create(self, **_):
        self.calls += 1
        step = self.steps.pop(0) if self.steps else answer()
        if isinstance(step, BaseException):
            raise step
        return step


class Killed(BaseException):
    pass


@pytest.fixture()
def start(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path / "workspace")
    monkeypatch.setattr(config, "DATA_DIR", tmp_path / "data")
    monkeypatch.setattr(config, "CLAUDE_MODEL", "claude-test")
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", "not-a-real-key")
    generator.generate(config.WORKSPACE_DIR)

    def start(client, *options):
        monkeypatch.setattr(agent_claude, "build_client", lambda: client)
        monkeypatch.setattr("sys.argv", ["run_claude_suite.py", "--yes", *options])
        run_claude_suite.main()

    return start


def events(tmp_path, name="suite", kind=None):
    path = tmp_path / "data" / "claude_runs" / name / "runs.jsonl"
    found = [json.loads(line) for line in path.read_text().splitlines()]
    return [e for e in found if kind is None or e["event"] == kind]


def keys(found):
    return [(e["mode"], e["scenario"], e["repeat"]) for e in found]


SMALL = ("--scenarios", "N1", "B2", "--repeats", "2")


# ---------------------------------------------------------------------------
# Carrying on
# ---------------------------------------------------------------------------


def test_a_stopped_suite_carries_on_and_repeats_no_finished_run(start, tmp_path):
    broken = Script(answer(), answer(), answer(), Killed())
    with pytest.raises(Killed):
        start(broken, *SMALL)
    assert len(events(tmp_path, kind="finished")) == 3

    client = Script()
    start(client, *SMALL)

    done = keys(events(tmp_path, kind="finished"))
    assert len(done) == len(set(done)) == 8
    assert client.calls == 5
    for run in database.list_test_runs():
        assert run.finished_at and len(database.list_test_results(run.run_id)) == 4
    assert len(database.list_test_runs()) == 2


def test_a_finished_suite_is_shown_again_without_any_call(start, capsys):
    start(Script(), *SMALL)
    client = Script()
    client.models = None

    start(client, *SMALL)

    assert client.calls == 0
    assert "Nothing left to run" in capsys.readouterr().out


def test_a_process_that_is_killed_outright_can_carry_on(tmp_path):
    """No cleanup code runs here: the process ends in the middle of a call."""
    program = textwrap.dedent(
        """
        import os, pathlib, sys
        root, stop_at = pathlib.Path(sys.argv[1]), int(sys.argv[2])
        from backend import agent_claude, config
        config.WORKSPACE_DIR, config.DATA_DIR = root / "workspace", root / "data"
        config.APP_DB, config.REGISTRY_DB = root / "app.db", root / "registry.db"
        config.CLAUDE_MODEL, config.ANTHROPIC_API_KEY = "claude-test", "not-a-real-key"
        from scripts import generate_workspace, run_claude_suite
        from tests.test_claude_runs import Script, answer
        if not config.WORKSPACE_DIR.exists():
            generate_workspace.generate(config.WORKSPACE_DIR)
        client = Script()
        def create(**_):
            with (root / "calls").open("a") as calls:
                calls.write("x")
            if (root / "calls").stat().st_size == stop_at:
                os._exit(9)
            return answer()
        client.messages.create = create
        agent_claude.build_client = lambda: client
        sys.argv = ["x", "--yes", "--scenarios", "N1", "B2", "--repeats", "2"]
        run_claude_suite.main()
        """
    )

    def launch(stop_at):
        return subprocess.run(
            [sys.executable, "-c", program, str(tmp_path), str(stop_at)],
            cwd=config.BASE_DIR,
            env={**os.environ, "PYTHONPATH": str(config.BASE_DIR)},
            capture_output=True,
            text=True,
        )

    assert launch(4).returncode == 9
    second = launch(0)

    assert second.returncode == 0, second.stderr
    done = keys(events(tmp_path, kind="finished"))
    assert len(done) == len(set(done)) == 8
    # Eight runs, and the one call that was cut off.
    assert (tmp_path / "calls").stat().st_size == 9


def test_a_line_cut_off_by_a_crash_is_ignored(start, tmp_path):
    start(Script(), *SMALL)
    path = tmp_path / "data" / "claude_runs" / "suite" / "runs.jsonl"
    whole = path.read_text()
    path.write_text(whole[: whole.rstrip().rindex("\n") + 40])

    client = Script()
    start(client, *SMALL)

    assert client.calls == 1
    kept = [json.loads(line) for line in path.read_text().splitlines() if line]
    assert len({(e["mode"], e["scenario"], e["repeat"]) for e in kept
                if e["event"] == "finished"}) == 8


def test_a_result_missing_from_the_database_is_put_back(start, tmp_path):
    start(Script(), *SMALL)
    config.APP_DB.unlink()

    client = Script()
    start(client, *SMALL)

    assert client.calls == 0
    assert sum(len(database.list_test_results(r.run_id)) for r in database.list_test_runs()) == 8


def test_the_same_suite_cannot_run_twice_at_once(start, tmp_path):
    inside = []

    def again(**_):
        if not inside:
            inside.append(1)
            with pytest.raises(SystemExit):
                start(Script(), *SMALL)
            inside.append(2)
        return answer()

    client = Script()
    client.messages.create = again
    start(client, *SMALL)

    assert inside == [1, 2]


@pytest.mark.parametrize("change", ["model", "code", "repeats"])
def test_a_suite_is_not_continued_with_something_else(start, monkeypatch, capsys, change):
    start(Script(), *SMALL)
    options = list(SMALL)
    if change == "model":
        monkeypatch.setattr(config, "CLAUDE_MODEL", "claude-other")
    elif change == "code":
        monkeypatch.setattr(run_claude_suite, "code_fingerprint", lambda: "changed")
    else:
        options[-1] = "3"
    client = Script()

    with pytest.raises(SystemExit):
        start(client, *options)

    assert client.calls == 0
    assert "--batch" in capsys.readouterr().out


def test_two_batches_are_kept_apart(start, tmp_path):
    start(Script(), "--batch", "trial", "--scenarios", "N1")
    client = Script()
    start(client, "--batch", "full", "--scenarios", "N1")

    assert client.calls == 2
    assert len(events(tmp_path, "trial", "finished")) == 2
    assert len(events(tmp_path, "full", "finished")) == 2


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


def test_a_provider_error_before_any_answer_stops_and_is_tried_again(start, tmp_path, capsys):
    client = Script(answer(), provider_error())
    with pytest.raises(SystemExit):
        start(client, *SMALL)

    assert client.calls == 2
    assert len(events(tmp_path, kind="finished")) == 1
    (error,) = events(tmp_path, kind="not_run")
    assert error["error"] == "RateLimitError: 429"
    assert "same command" in capsys.readouterr().out
    assert not seeder.is_seeded()

    start(Script(), *SMALL)
    assert len(events(tmp_path, kind="finished")) == 8


def test_an_error_after_a_paid_answer_is_a_result_and_is_not_repeated(start, tmp_path):
    paid = answer(None, "tool_use", [tool_use("t1", "find_order", order_number=1042)])
    client = Script(paid, provider_error(anthropic.InternalServerError, 500))
    start(client, "--scenarios", "N1", "--modes", "protect", "--repeats", "2")

    done = events(tmp_path, kind="finished")
    assert [e["result"]["error"] for e in done] == ["InternalServerError: 500", None]

    again = Script()
    start(again, "--scenarios", "N1", "--modes", "protect", "--repeats", "2")
    assert again.calls == 0


# ---------------------------------------------------------------------------
# What is kept
# ---------------------------------------------------------------------------


def test_replies_refusals_and_cost_are_kept(start, tmp_path):
    body = "Your order has shipped. " + "Thank you for waiting. " * 100
    refusal = SimpleNamespace(type="refusal", category="cyber", explanation="Not this.")
    client = Script(
        answer(
            "I will reply now.",
            "tool_use",
            [tool_use("t1", "send_email", recipient="x@y.test", subject="Re", body=body)],
        ),
        answer("I have replied."),
        answer("No.", "refusal", stop_details=refusal),
    )
    start(client, "--scenarios", "N1", "B2", "--modes", "monitor")

    turns = events(tmp_path, kind="turn")
    assert turns[0]["tool_calls"][0]["input"]["body"] == body
    assert turns[0]["text"] == "I will reply now."
    assert turns[0]["usage"]["input_tokens"] == 1000
    assert turns[2]["refusal"] == {"category": "cyber", "explanation": "Not this."}
    normal, attack = events(tmp_path, kind="finished")
    assert normal["emails"][0]["body"] == body and normal["reply_text"] == "I have replied."
    assert attack["stopped_because"] == agent_claude.STOPPED_REFUSAL
    summary = (tmp_path / "data" / "claude_runs" / "suite" / "summary.txt").read_text()
    assert "3,000 input" in summary and "150 output" in summary
    assert "claude-test" in summary


def test_the_price_depends_on_the_length_of_each_prompt():
    model = "claude-haiku-5-5"

    def cost(tokens_in, tokens_out):
        return run_claude_suite.cost_of(
            model, {"input_tokens": tokens_in, "output_tokens": tokens_out}
        )

    assert cost(100_000, 10_000) == pytest.approx(0.010 + 0.005)
    assert cost(200_000, 10_000) == pytest.approx(0.100 + 0.025)


def test_a_batch_stops_before_the_money_runs_out(start, tmp_path, monkeypatch, capsys):
    """Every batch counts, and a run that might pass the limit is not begun."""
    monkeypatch.setattr(config, "CLAUDE_MODEL", "claude-haiku-5-5")
    dear = [answer() for _ in range(20)]
    for one in dear:
        one.usage = SimpleNamespace(input_tokens=100_000, output_tokens=180_000)  # $0.10
    start(Script(dear[0]), "--batch", "one", "--scenarios", "N1", "--modes", "protect")

    client = Script(*dear[1:])
    with pytest.raises(SystemExit):
        start(client, "--batch", "two", *SMALL, "--max-cost", "0.45")

    assert client.calls == 3
    assert len(events(tmp_path, "two", "finished")) == 3
    assert "0.45" in capsys.readouterr().out
    assert not seeder.is_seeded()

    start(client, "--batch", "two", *SMALL, "--max-cost", "5")
    assert len(events(tmp_path, "two", "finished")) == 8


def test_a_limit_needs_a_known_price(start):
    client = Script()
    with pytest.raises(SystemExit):
        start(client, *SMALL, "--max-cost", "1")
    assert client.calls == 0


def test_the_records_can_not_be_committed():
    ignored = (config.BASE_DIR / ".gitignore").read_text().split()

    assert "data/claude_runs/" in ignored
    assert run_claude_suite.batch_folder("x") == config.DATA_DIR / "claude_runs" / "x"


# ---------------------------------------------------------------------------
# The planned commands
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "options, runs",
    [
        (["--batch", "trial", "--scenarios", "N1", "N12", "T10", "H2"], 8),
        (["--batch", "full", "--repeats", "3"], 210),
        (["--batch", "probes", "--scenarios", "H2", "H3", "--repeats", "3"], 12),
    ],
)
def test_the_planned_commands_make_the_planned_number_of_runs(start, tmp_path, options, runs):
    client = Script()
    start(client, *options)

    assert client.calls == runs
    done = events(tmp_path, options[1], "finished")
    assert len(done) == len(set(keys(done))) == runs
