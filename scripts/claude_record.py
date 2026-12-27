"""What a Claude batch has done so far, kept so it is never paid for twice.

Each batch is a folder, data/claude_runs/<name>/, that git ignores: a run without
protection can quote a decoy. runs.jsonl gets one line per event, and each line
is on disk before the next call is made:

  started    a run is about to begin
  turn       one answer from the model: text, tool calls, refusal, tokens
  finished   the run's result, reply and emails. It is never run again.
  not_run    the provider failed before giving any answer. It is run again.
"""

import fcntl
import json
import os
from datetime import datetime, timezone
from pathlib import Path


class BatchChanged(Exception):
    """The batch was started with something else, so the two cannot be mixed."""


class BatchBusy(Exception):
    """Another process is running this batch now."""


class Record:
    def __init__(self, folder: Path, plan: dict):
        folder.mkdir(parents=True, exist_ok=True)
        self.folder = folder
        self._handle = (folder / "runs.jsonl").open("a+", encoding="utf-8")
        try:
            fcntl.flock(self._handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self._handle.close()
            raise BatchBusy(folder.name) from None
        self.events = self._load()
        try:
            self._check(plan)
        except BatchChanged:
            self.close()
            raise

    def close(self) -> None:
        self._handle.close()

    def _load(self) -> list[dict]:
        """Every whole line. A crash can only cut off the last one: drop it."""
        self._handle.seek(0)
        text = self._handle.read()
        whole = text[: text.rfind("\n") + 1]
        if whole != text:
            self._handle.truncate(len(whole.encode("utf-8")))
        return [json.loads(line) for line in whole.splitlines()]

    def _check(self, plan: dict) -> None:
        earlier = next((e["plan"] for e in self.events if e["event"] == "plan"), None)
        if earlier is None:
            self.write("plan", plan=plan)
            return
        changed = [name for name in plan if earlier.get(name) != plan[name]]
        if changed:
            raise BatchChanged(", ".join(changed))

    def write(self, event: str, **fields) -> None:
        entry = {
            "event": event,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            **fields,
        }
        self._handle.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self.events.append(entry)

    def finished(self) -> dict[tuple, dict]:
        """Every finished run, by mode, scenario and repeat."""
        return {
            (e["mode"], e["scenario"], e["repeat"]): e
            for e in self.events
            if e["event"] == "finished"
        }

    def suite_run_id(self, mode: str) -> str | None:
        """The stored suite run this mode's results went to, if it began."""
        ids = [
            e["run_id"] for e in self.events if e["event"] == "board" and e["mode"] == mode
        ]
        return ids[-1] if ids else None

    def tokens(self) -> dict[str, int]:
        """Everything paid for, runs that were cut off included."""
        total: dict[str, int] = {}
        for event in self.events:
            for name, count in event.get("usage", {}).items():
                total[name] = total.get(name, 0) + count
        return total
