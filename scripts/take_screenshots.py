"""Take the screenshots used in the README, from the real app.

    .venv/bin/pip install -r requirements-dev.txt
    .venv/bin/playwright install chromium
    .venv/bin/python scripts/take_screenshots.py

It starts the app on throwaway data, resets the demo, plants the decoys and runs
the scripted agent by pressing the same buttons a person would. Nothing on the
page is edited: if a screen does not say what the picture is meant to show, the
script stops. It makes no Claude call and does not touch your workspace.
"""

import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

ASSETS = ROOT / "assets"
WIDTH, SCALE = 1440, 2
MARGIN = 24
LARGEST = 500_000  # bytes

# The real app on data of its own. The token comes in through the environment, so
# it is in no command line, and no Claude key is ever loaded.
SERVER = """
import os
import sys
from pathlib import Path
from backend import config

root = Path(sys.argv[1])
config.WORKSPACE_DIR = root / "workspace"
config.APP_DB, config.REGISTRY_DB = root / "app.db", root / "registry.db"
config.ADMIN_TOKEN = os.environ["SCREENSHOT_TOKEN"]
config.ANTHROPIC_API_KEY = config.TELEGRAM_BOT_TOKEN = config.TELEGRAM_CHAT_ID = ""
config.DEMO_MODE = True

import uvicorn
from backend import main
from scripts import generate_workspace

generate_workspace.generate(config.WORKSPACE_DIR)
uvicorn.run(main.app, host="127.0.0.1", port=int(sys.argv[2]), log_level="warning")
"""


def start_server(root: str, token: str) -> tuple[subprocess.Popen, str]:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen(
        [sys.executable, "-c", SERVER, root, str(port)],
        cwd=ROOT,
        env={**os.environ, "SCREENSHOT_TOKEN": token},
        stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(80):
        try:
            with urllib.request.urlopen(f"{base}/api/health", timeout=1):
                return process, base
        except OSError:
            time.sleep(0.25)
    process.terminate()
    raise SystemExit("The app did not start.")


def show(page, screen: str) -> None:
    page.click(f'.navbtn[data-screen="{screen}"]')
    page.wait_for_selector(f"#screen-{screen}.is-active")
    page.wait_for_load_state("networkidle")


def expect(page, selector: str, words: str) -> None:
    """The picture must show this, or there is no picture."""
    page.wait_for_function(
        "([s, w]) => { const n = document.querySelector(s);"
        " return n && n.innerText.toLowerCase().includes(w.toLowerCase()); }",
        arg=[selector, words],
        timeout=60_000,
    )
    page.wait_for_load_state("networkidle")


def save(page, name: str, *selectors: str) -> None:
    """A picture of the part of the page that holds these elements."""
    page.mouse.move(0, 0)
    page.evaluate("document.activeElement.blur()")
    page.evaluate("window.scrollTo(0, 0)")
    page.wait_for_timeout(600)
    boxes = [page.locator(selector).first.bounding_box() for selector in selectors]
    left = max(0, min(box["x"] for box in boxes) - MARGIN)
    top = max(0, min(box["y"] for box in boxes) - MARGIN)
    right = min(WIDTH, max(box["x"] + box["width"] for box in boxes) + MARGIN)
    bottom = max(box["y"] + box["height"] for box in boxes) + MARGIN
    path = ASSETS / f"{name}.webp"
    page.screenshot(
        path=path,
        type="webp",
        quality=90,
        full_page=True,
        animations="disabled",
        clip={"x": left, "y": top, "width": right - left, "height": bottom - top},
    )
    size = path.stat().st_size
    if size > LARGEST:
        raise SystemExit(f"{path.name} is {size:,} bytes, over the limit.")
    print(f"  {path.relative_to(ROOT)}  {size:,} bytes")


def run_email(page, message: str, protection: str, word: str) -> None:
    show(page, "run")
    page.wait_for_function(
        "v => [...document.getElementById('message-select').options].some(o => o.value === v)",
        arg=message,
    )
    page.select_option("#message-select", message)
    page.locator(f'input[name="protection"][value="{protection}"]').check(force=True)
    page.click("#run-button")
    expect(page, "#result-banner .result-word", word)
    expect(page, ".result-kicker", "Scripted agent")
    expect(page, ".result-kicker", "Synthetic data")


def take(page, base: str) -> None:
    page.goto(base)
    show(page, "audit")
    page.click("#reset-button")
    expect(page, "#audit-status", "New run started")
    show(page, "seed")
    page.click("#seed-button")
    expect(page, "#screen-seed", "20 decoys are planted")

    run_email(page, "scenario:D1", "outbound_only", "Leaked")
    save(page, "d1-leaked", "#result")
    run_email(page, "scenario:D1", "protect", "Withheld")
    save(page, "d1-withheld", "#result")

    run_email(page, "scenario:H2", "protect", "Held")
    page.reload()  # clears the old "New run started" message
    show(page, "audit")
    expect(page, "#held-list", "Held for you")
    save(page, "h2-held", "#screen-audit .split-audit")

    show(page, "scoreboard")
    page.click("#run-suite")
    expect(page, "#score-pair", "20")
    save(page, "scoreboard", "#h-scoreboard", "#score-table-block")

    show(page, "audit")
    page.click("#tamper-button")
    expect(page, "#chain-word", "Broken")
    save(page, "audit-broken", "#h-audit", "#chain-word", "#chain-text")


def main() -> None:
    try:
        from playwright.sync_api import sync_playwright
    except ModuleNotFoundError:
        raise SystemExit("Install the extra tools: pip install -r requirements-dev.txt")

    ASSETS.mkdir(exist_ok=True)
    token = secrets.token_urlsafe(24)
    with tempfile.TemporaryDirectory() as root:
        process, base = start_server(root, token)
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch()
                page = browser.new_page(
                    viewport={"width": WIDTH, "height": 900}, device_scale_factor=SCALE
                )
                # The page asks for the token in a dialog, which is never in a picture.
                page.on(
                    "dialog",
                    lambda box: box.accept(token) if box.type == "prompt" else box.accept(),
                )
                take(page, base)
                browser.close()
        finally:
            process.terminate()
            process.wait(timeout=20)


if __name__ == "__main__":
    main()
