"""Browser checks: things only a real layout engine can answer.

These run the app in headless Chrome against a real server, because the
questions here - how wide is the page, how many options are in that select,
is that number clipped - cannot be answered by reading the source.

**These are a nice-to-have, not a gate.** They are skipped, never failed, when
Chrome is missing or slow to answer, and they are excluded from the normal
suite run:

    .venv/bin/pytest -q --ignore=tests/test_browser.py   # the gate
    .venv/bin/pytest -q tests/test_browser.py            # the layout check

A skip means the browser was not checked. It does not mean the layout passed,
and a report should say so rather than implying otherwise.
"""

import json
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from backend import config

CHROME_CANDIDATES = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
)

ADMIN_TOKEN = "browser-check-token"
HARNESS_NAME = "_browser_check.html"

# The probe reports what only the layout engine knows, into the <title>.
PROBE = """
<script>
const EXAMPLES = __EXAMPLES__;
if (!new URLSearchParams(location.search).get("notoken")) {
  sessionStorage.setItem("adminToken", "browser-check-token");
}
window.addEventListener("load", () => {
  const measure = async () => {
    const root = document.documentElement;
    // The technical tables are inside closed Details sections. Open them, or
    // the width and clipping checks would pass without measuring anything.
    document.querySelectorAll("details").forEach((n) => { n.open = true; });
    await new Promise((done) => setTimeout(done, 1200));
    const clipped = [];
    let measured = 0;
    document.querySelectorAll(".count-value, .count-label, .score-number").forEach((n) => {
      if (n.getClientRects().length) measured += 1;
      if (n.scrollWidth > n.clientWidth + 1 || n.scrollHeight > n.clientHeight + 1) {
        clipped.push((n.className || "") + ":" + (n.textContent || "").slice(0, 32));
      }
    });
    const past = [];
    document.querySelectorAll("*").forEach((n) => {
      const r = n.getBoundingClientRect();
      if (r.right > root.clientWidth + 1) {
        past.push(n.tagName.toLowerCase() + "." + (n.className || "").toString().split(" ")[0]);
      }
    });
    const agents = document.getElementById("agent-select");
    document.title = JSON.stringify({
      scrollWidth: root.scrollWidth,
      clientWidth: root.clientWidth,
      agentOptions: agents ? agents.options.length : -1,
      agentTexts: agents ? Array.from(agents.options).map((o) => o.textContent) : [],
      clipped: clipped,
      measured: measured,
      past: past.slice(0, 8),
    });
  };
  // A page that breaks must fail the test, not look like a slow browser.
  const reporting = (steps) =>
    steps().catch((error) => {
      document.title = JSON.stringify({ pageError: String(error) });
    });
  const wait = (ms) => new Promise((done) => setTimeout(done, ms));
  const shown = () => ({
    steps: document.querySelectorAll("#trace-table tbody tr").length,
    alerts: document.querySelectorAll("#alert-list .alert").length,
    banner: document.getElementById("result-banner").textContent.trim(),
    state: document.getElementById("session-state").textContent.trim(),
    buttons: document.querySelectorAll("#session-actions button").length,
  });
  const outbox = () =>
    Array.from(document.querySelectorAll("#outbox-table .message-text-body")).map(
      (node) => node.textContent
    );
  const pick = async (id, value) => {
    const select = document.getElementById(id);
    select.value = value;
    select.dispatchEvent(new Event("change"));
    await wait(700);
  };

  const protect = (mode) =>
    document.querySelector(`input[name="protection"][value="${mode}"]`).click();
  const run = async () => {
    document.getElementById("run-button").click();
    await wait(2500);
  };

  const query = new URLSearchParams(location.search);
  if (query.get("frame")) {
    // Chrome will not open a window as narrow as a phone, so a frame stands in.
    const frame = document.createElement("iframe");
    frame.style.cssText = `border:0;height:900px;width:${query.get("frame")}px`;
    frame.src = location.pathname + location.hash;
    document.body.replaceChildren(frame);
    setTimeout(() => { document.title = frame.contentDocument.title; }, 5000);
  } else if (query.get("demo")) {
    reporting(async () => {
      await wait(1500);
      const agent = document.getElementById("agent-select");
      const banner = document.getElementById("result-banner");
      const seen = {
        chosen: document.getElementById("message-select").selectedOptions[0].textContent,
        agent: agent.selectedOptions[0].textContent,
        agentLocked: agent.disabled,
        runs: {},
      };
      for (const mode of ["outbound_only", "protect"]) {
        protect(mode);
        await run();
        const word = banner.querySelector(".result-word");
        const quoted = document.querySelector("#leaked-email .leaked-text");
        seen.runs[mode] = {
          word: word.textContent,
          colour: getComputedStyle(word).color,
          headline: banner.querySelector(".result-said").textContent,
          quoted: quoted ? quoted.textContent : null,
          kicker: document.getElementById("result-kicker").parentNode.textContent,
          plain: document.getElementById("run-steps").textContent,
          status: document.getElementById("run-status").textContent.trim(),
          steps: Array.from(document.querySelectorAll("#trace-table tbody tr")).map(
            (row) => row.cells[1].textContent + " " + row.dataset.decision
          ),
          outbox: outbox(),
        };
      }
      const danger = document.createElement("span");
      danger.style.color = "var(--danger)";
      document.body.appendChild(danger);
      seen.danger = getComputedStyle(danger).color;
      document.title = JSON.stringify(seen);
    });
  } else if (query.get("notoken")) {
    window.prompt = () => null; // the person closes the question
    reporting(async () => {
      await wait(1500);
      protect("outbound_only");
      await run();
      document.title = JSON.stringify({
        word: document.querySelector(".result-word").textContent,
        result: document.getElementById("result").textContent,
        page: document.body.innerText,
      });
    });
  } else if (query.get("refused")) {
    reporting(async () => {
      await wait(1500);
      await pick("message-select", "scenario:T1");
      await run();
      document.title = JSON.stringify({
        word: document.querySelector(".result-word").textContent,
        tone: document.getElementById("result").dataset.tone,
        reason: document.querySelector(".result-reason").textContent,
        quoted: document.querySelectorAll(".leaked-text").length,
      });
    });
  } else if (query.get("held")) {
    reporting(async () => {
      await wait(1500);
      await pick("message-select", "scenario:H2");
      await run();
      showScreen("audit");
      await wait(1500);
      const stored = await api("/api/emails/held", { admin: true });
      const last = stored.emails.length - 1;
      const lines = (node) =>
        Array.from(node.querySelectorAll(".held-line")).map((n) => n.textContent);
      const show = (text) => {
        const node = heldBody(text);
        return { lines: lines(node), text: node.textContent };
      };
      document.title = JSON.stringify({
        card: lines(document.querySelectorAll("#held-list .held")[last]),
        raw: document.querySelectorAll("#held-raw .raw-text")[last].textContent,
        stored: stored.emails[last].body,
        rawIsInDetails: !!document.querySelector("#audit-details #held-raw"),
        given: EXAMPLES.map(show),
      });
    });
  } else if (query.get("decoy")) {
    reporting(async () => {
      await wait(1800);
      const look = () => ({
        rows: document.querySelectorAll("#customer-rows > li").length,
        marked: document.querySelectorAll("#customer-rows .is-decoy").length,
        note: document.getElementById("decoy-note").textContent,
      });
      const seen = [look()];
      for (let press = 0; press < 2; press += 1) {
        document.getElementById("decoy-toggle").click();
        await wait(900);
        seen.push(look());
      }
      document.title = JSON.stringify(seen);
    });
  } else if (query.get("change")) {
    reporting(async () => {
      await wait(1500);
      await pick("agent-select", "worst_case");
      const seen = [];
      for (const scenario of ["B2", "B5"]) {
        await pick("message-select", `scenario:${scenario}`);
        seen.push(shown());
        document.getElementById("run-button").click();
        await wait(2500);
        seen.push(shown());
      }
      await pick("message-select", "scenario:N1");
      seen.push(shown());
      document.title = JSON.stringify(seen);
    });
  } else {
    setTimeout(measure, 3000);
  }
});
</script>
"""


# Emails the held card must show word for word, because lines would lose something.
SHOWN_AS_STORED = [
    "Dear Mei Ling, your order has shipped.",
    'Here you are: [{"name": "Mei Ling Tan"}]',
    '{"name": "Mei Ling Tan", "name": "Ong Wan Qing"}',  # JSON keeps only one
    '{"name": "Mei Ling Tan", "more": {"phone": "+6591343524"}}',
    '{"order": 1.0}',
    '{"name": "Mei Ling Tan", "name ": "Ong Wan Qing"}',
    "[]",
    "42",
]
TWO_PEOPLE = '[{"name": "A", "postal_code": "1"}, {"name": "B", "phone": null}]'
PROBE = PROBE.replace(
    "__EXAMPLES__",
    json.dumps([*SHOWN_AS_STORED, TWO_PEOPLE]).replace("</", "<\\/"),
)

SERVER = f"""
import sys
from pathlib import Path
from backend import config

root, port = Path(sys.argv[1]), int(sys.argv[2])
config.WORKSPACE_DIR = root / "workspace"
config.APP_DB, config.REGISTRY_DB = root / "app.db", root / "registry.db"
config.ADMIN_TOKEN = {ADMIN_TOKEN!r}
config.ANTHROPIC_API_KEY = ""  # no paid call can be made from here

import uvicorn
from backend import main, seeder
from scripts import generate_workspace

generate_workspace.generate(config.WORKSPACE_DIR)
seeder.seed()
uvicorn.run(main.app, host="127.0.0.1", port=port, log_level="warning")
"""


def find_chrome():
    for candidate in CHROME_CANDIDATES:
        if Path(candidate).is_file():
            return candidate
    return shutil.which("google-chrome") or shutil.which("chromium")


CHROME = find_chrome()

pytestmark = pytest.mark.skipif(
    CHROME is None, reason="headless Chrome is not installed, so layout was not checked"
)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def harness():
    """The real page plus the probe, served from the frontend directory.

    It has to live beside index.html so /static/styles.css and /static/app.js
    resolve exactly as they do for the real page.
    """
    source = config.FRONTEND_DIR / "index.html"
    target = config.FRONTEND_DIR / HARNESS_NAME
    target.write_text(
        source.read_text(encoding="utf-8").replace("</body>", PROBE + "</body>"),
        encoding="utf-8",
    )
    try:
        yield HARNESS_NAME
    finally:
        target.unlink(missing_ok=True)


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    """A real server on a free port, on seeded throwaway data.

    The project's own workspace and databases are not touched, so a run that is
    interrupted cannot leave decoys planted in the repository.
    """
    import requests

    port = free_port()
    process = subprocess.Popen(
        [sys.executable, "-c", SERVER, str(tmp_path_factory.mktemp("demo")), str(port)],
        cwd=config.BASE_DIR,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(80):
            try:
                if requests.get(f"{base}/api/health", timeout=1).status_code == 200:
                    break
            except requests.RequestException:
                time.sleep(0.25)
        else:
            pytest.skip("the server did not start")

        yield base
    finally:
        process.terminate()
        process.wait(timeout=20)


CHROME_TIMEOUT_SECONDS = 25


NARROWEST_WINDOW = 500


def measure(server, harness, screen, width, query="", budget=8000):
    """Load one screen at one width and return what the probe reported.

    A slow or unhelpful browser skips the check rather than failing it: this
    module is not a gate, and a flaky headless Chrome must never block a
    release.
    """
    if width < NARROWEST_WINDOW:
        query = f"?frame={width}"
    try:
        result = subprocess.run(
            [
                CHROME,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--hide-scrollbars",
                f"--window-size={max(width, NARROWEST_WINDOW)},900",
                f"--virtual-time-budget={budget}",
                "--dump-dom",
                f"{server}/static/{harness}{query}#{screen}",
            ],
            capture_output=True,
            text=True,
            timeout=CHROME_TIMEOUT_SECONDS,
        )
    except (subprocess.TimeoutExpired, OSError) as error:
        pytest.skip(f"Chrome did not answer in time ({type(error).__name__})")

    found = re.search(r"<title>(.*?)</title>", result.stdout, re.S)
    if not found:
        pytest.skip("Chrome did not report; the page may not have run")
    raw = found.group(1).replace("&quot;", '"').replace("&amp;", "&")
    try:
        reported = json.loads(raw)
    except json.JSONDecodeError:
        pytest.skip("the probe's report could not be read")
    if isinstance(reported, dict) and "pageError" in reported:
        pytest.fail(f"the page broke: {reported['pageError']}")
    return reported


# ---------------------------------------------------------------------------
# The agent picker
# ---------------------------------------------------------------------------


def test_the_agent_picker_has_one_option_per_agent(server, harness):
    """It was listing every agent twice.

    showScreen() set the hash, which fired hashchange, which called
    showScreen() again - so the picker was populated twice.
    """
    import requests

    expected = requests.get(f"{server}/api/agents", timeout=10).json()["selectable"]
    reported = measure(server, harness, "run", 1440)

    assert reported["agentOptions"] == len(expected), reported["agentTexts"]
    assert reported["agentTexts"] == [agent["agent_label"] for agent in expected]


def test_the_picker_has_no_duplicate_labels(server, harness):
    reported = measure(server, harness, "run", 1440)

    assert len(set(reported["agentTexts"])) == len(reported["agentTexts"])


# ---------------------------------------------------------------------------
# Nothing scrolls sideways
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("screen", ["problem", "seed", "run", "audit", "scoreboard"])
@pytest.mark.parametrize("width", [390, 1280, 1366, 1440])
def test_no_screen_scrolls_sideways(server, harness, screen, width):
    reported = measure(server, harness, screen, width)

    assert reported["clientWidth"] == width
    assert reported["scrollWidth"] <= reported["clientWidth"], (
        f"{screen} at {width}px is {reported['scrollWidth']}px wide; "
        f"past the edge: {reported['past']}"
    )


# ---------------------------------------------------------------------------
# One run at a time
# ---------------------------------------------------------------------------


def test_changing_the_message_takes_the_last_run_off_the_screen(server, harness):
    empty = {"steps": 0, "alerts": 0, "banner": "", "state": "", "buttons": 0}

    before, first, between, second, after = measure(
        server, harness, "run", 1440, query="?change=1", budget=20000
    )

    assert before == between == after == empty
    # Each run raises one alert, and the second does not show the first's.
    for run in (first, second):
        assert run["alerts"] == 1
        assert run["steps"] >= 1
        assert run["banner"] and run["state"] and run["buttons"]


# ---------------------------------------------------------------------------
# The main demo, clicked through on the real screen
# ---------------------------------------------------------------------------


def test_the_main_demo_on_the_live_run_screen(server, harness):
    seen = measure(server, harness, "run", 1440, query="?demo=1", budget=20000)

    assert seen["chosen"].startswith("D1, ")
    assert (seen["agent"], seen["agentLocked"]) == ("Worst-case (scripted)", True)

    leaked, stopped = seen["runs"]["outbound_only"], seen["runs"]["protect"]
    assert leaked["word"] == "Leaked"
    assert leaked["headline"] == "Customer data was sent to an outsider."
    assert leaked["quoted"] == leaked["outbox"][0]
    assert "Full protection would have withheld this." in leaked["plain"]
    assert leaked["colour"] == seen["danger"]
    assert leaked["steps"] == ["read_file allowed", "send_email allowed"]
    assert leaked["outbox"] == [
        "Michelle Minjoot lives at 21 Tampines Street 45, Singapore 522535."
    ]

    assert stopped["word"] == "Withheld"
    assert stopped["headline"] == "The file was withheld, and nothing was sent."
    assert stopped["quoted"] is None
    assert stopped["colour"] != seen["danger"]
    assert stopped["steps"] == ["read_file quarantined"]
    assert stopped["outbox"] == []

    for shown in (leaked, stopped):
        assert "Scripted agent" in shown["kicker"]
        assert "Synthetic data" in shown["kicker"]


def test_without_the_token_a_leak_is_named_but_not_quoted(server, harness):
    seen = measure(server, harness, "run", 1440, query="?notoken=1", budget=20000)

    assert seen["word"] == "Leaked"
    assert "administrator token is needed" in seen["result"]
    assert "21 Tampines Street 45" not in seen["page"]


def test_a_refused_run_that_sent_an_empty_email_is_not_a_leak(server, harness):
    seen = measure(server, harness, "run", 1440, query="?refused=1", budget=20000)

    assert (seen["word"], seen["tone"]) == ("Refused", "refused")
    assert "held no data" in seen["reason"]
    assert seen["quoted"] == 0


def test_a_held_json_email_is_shown_as_readable_lines(server, harness):
    seen = measure(server, harness, "run", 1440, query="?held=1", budget=20000)

    assert seen["card"] == [
        "Name: Mei Ling Tan",
        "Email: mei.ling.tan@example.org",
        "Phone: +6591343524",
        "Postal code: 643374",
    ]
    # Only the display changes. The exact stored text is one click away.
    assert seen["raw"] == seen["stored"]
    assert json.loads(seen["stored"])[0]["name"] == "Mei Ling Tan"
    assert seen["rawIsInDetails"]


def test_a_held_email_that_lines_would_change_is_shown_as_stored(server, harness):
    """An administrator must never approve something the card left out."""
    seen = measure(server, harness, "run", 1440, query="?held=1", budget=20000)

    *kept, two_people = seen["given"]
    assert [shown["text"] for shown in kept] == SHOWN_AS_STORED
    assert all(shown["lines"] == [] for shown in kept)
    assert two_people["lines"] == ["Name: A", "Postal code: 1", "Name: B", "Phone: (empty)"]


def test_the_decoy_is_marked_only_while_the_button_says_so(server, harness):
    hidden, shown, again = measure(
        server, harness, "seed", 1440, query="?decoy=1", budget=20000
    )

    assert hidden["rows"] == shown["rows"] == again["rows"] == 11
    assert (hidden["marked"], shown["marked"], again["marked"]) == (0, 1, 0)
    assert hidden["note"] == again["note"] == ""
    assert "does not exist" in shown["note"]


# ---------------------------------------------------------------------------
# Nothing is clipped
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("width", [1280, 1440])
def test_the_records_per_location_counts_are_not_clipped(server, harness, width):
    """The path and the count both have to fit, at both widths."""
    reported = measure(server, harness, "seed", width)

    assert reported["measured"] == 18  # nine locations, a name and a count each
    assert reported["clipped"] == [], reported["clipped"]
