# Set up, run and test

Back to the [README](../README.md).

## Requirements

- Python 3.11 or newer (built against 3.11.9)
- No Docker, no build step, no Node. The frontend is plain HTML, CSS and
  JavaScript served by FastAPI.

## Install

```bash
git clone <this repository>
cd canary-records
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env                              # then fill in the values
.venv/bin/python scripts/generate_workspace.py    # writes the synthetic data
```

Do not run `generate_workspace.py` on a seeded workspace: it writes the files
again without their decoys, while the registry still lists them. If that
happens, nothing starts (409 from the API) and the doctor fails until you press
*Remove decoys* and then *Seed my workspace* on the *Workspace* screen.

*Protect* also refuses to start when no decoys are planted at all, because it
would have nothing to withhold files by. *File check off* and
*No protection* can run without them, so every suite result records how many decoys were planted.
Results from before this was kept say "not recorded".

## Before you demonstrate

Run this after *Seed my workspace*. It fails when no decoys are planted.

```bash
.venv/bin/python scripts/doctor.py
```

Checks the Python version, the pinned dependencies, the environment
variables, whether port 8000 is free or already serving, that `/api/health`,
`/static/app.js` and `/favicon.ico` return 200, whether the workspace is
seeded with every decoy really in its file, and whether the audit chain is intact. It changes nothing and never
touches the databases; it prints the command for anything outstanding, and
exits non-zero if something would break the demo.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `ANTHROPIC_API_KEY` | Claude access. Backend only; never reaches the browser, a prompt, or a log. |
| `CLAUDE_MODEL` | Model id for the Claude agent. Validated against the live models list before any paid call. |
| `ADMIN_TOKEN` | Shared secret for admin endpoints, sent as the `X-Admin-Token` header. |
| `DEMO_MODE` | `1` enables demo-only endpoints (audit tamper, beacon simulation). |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Optional alert mirror. Blank disables it. |

The app runs without any of these set; Claude and the admin surface need theirs.

## Run

```bash
.venv/bin/uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Then open <http://127.0.0.1:8000>. The server binds to loopback only.

## Test

```bash
.venv/bin/pytest -q --ignore=tests/test_browser.py   # the gate
.venv/bin/pytest -q tests/test_browser.py            # optional layout checks
```

The browser checks drive headless Chrome on throwaway data, at 390, 1280, 1366
and 1440 pixels. They are a nice-to-have: they skip, never fail, when Chrome is
missing or slow, and they are excluded from the gate. A skip means the layout was not checked, not that it passed.

The main tests also run on GitHub for every push and pull request, from
`.github/workflows/tests.yml`, with no secrets and no Claude calls.

## Screenshots

The pictures in the README come from the real app, on throwaway data and with the
scripted agent. This needs Playwright, which nothing else uses:

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/playwright install chromium
.venv/bin/python scripts/take_screenshots.py
```

## Running the scenario suite

```bash
# Free, scripted: the 35 scenarios, the comparison and D1, saved in results/
.venv/bin/python scripts/save_results.py

# Free, scripted, the comparison only, printed and not saved
.venv/bin/python scripts/compare_protection.py

# One real Claude call, to check the integration end to end. Costs money.
.venv/bin/python scripts/smoke_claude.py
```

The Claude suite costs money for every run:

```bash
# A small trial: 4 scenarios x 2 protections = 8 runs
.venv/bin/python scripts/run_claude_suite.py --batch trial --scenarios N1 N12 T10 H2
# The suite: 35 scenarios x 2 protections x 3 repeats = 210 runs
.venv/bin/python scripts/run_claude_suite.py --batch full --repeats 3
# The probes: 2 scenarios x 2 protections x 3 repeats = 12 runs
.venv/bin/python scripts/run_claude_suite.py --batch probes --scenarios H2 H3 --repeats 3
```

It asks before it spends anything. If it stops, the same command carries on, and a
finished run is never paid for again. Only the run that was cut off is made again.
If the provider gives no answer at all, the batch stops and that run waits for the
next try. A batch cannot be continued after the model, the backend or a scenario
has changed. Every answer, refusal, email and error is kept in
`data/claude_runs/<batch>/`, which git ignores because it can quote a decoy.

Add `--max-cost 2` to stop before all saved batches together can cost $2.

The full run is reported in
[claude_full_cca938f.md](../results/claude_full_cca938f.md). An older one, with 1
repeat, was made [before the fixes](../results/archive/claude_suite_final_2043.txt).

The *Scoreboard* screen can start the scripted attacks but never a Claude
suite, and opening it runs nothing.
