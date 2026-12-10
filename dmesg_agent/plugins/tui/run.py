"""Child-process management for the `tui` command plugin.

The dashboard never runs the diagnosis in-process: it spawns
`python -m dmesg_agent.cli … --json -v` and reads both pipes through daemon
threads (a verbose child writing megabytes of streaming answer to stderr must
not deadlock a parent that only drains stdout). The runner is injectable so
tests drive the whole lifecycle with a fake child, like the web plugin's
`JobManager(runner=…)`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections import deque

from . import view


def build_cmd(forwarded: list[str]) -> list[str]:
    """The child command: everything the user forwarded, plus --json and -v."""
    toks = [t for t in forwarded if t != "--json"]
    return [sys.executable, "-m", "dmesg_agent.cli", *toks, "--json", "-v"]


class _State:
    def __init__(self) -> None:
        self.stages: dict[str, str] = {}
        self.noise: deque[str] = deque(maxlen=5)
        self.stdout_lines: list[str] = []
        self.result: dict | None = None
        self.printed_block = False


def parse_result(text: str) -> dict | None:
    """The child's stdout is the final JSON; tolerate a stray prompt line before it."""
    text = text.strip()
    if not text:
        return None
    try:
        obj = json.loads(text)
    except ValueError:
        obj = None
    if isinstance(obj, dict):
        return obj
    start = text.find("{")
    if start < 0:
        return None
    try:
        obj = json.loads(text[start:])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


def _pump(stream, on_line) -> None:
    try:
        for raw in stream:
            on_line(raw.rstrip("\n"))
    except (OSError, ValueError):
        pass


def _redraw(out, state: _State, width: int, color: bool) -> None:
    lines = view.render_checklist(state.stages, width, color)
    block = "".join(f"\r\x1b[K{line}\n" for line in lines)
    if state.printed_block:
        out.write(f"\x1b[{len(lines)}A")
    else:
        state.printed_block = True
    out.write(block)
    out.flush()


def run(forwarded: list[str], live: bool, width: int, color: bool,
        meta: dict | None = None, runner=None) -> int:
    """Run one diagnosis child and render the dashboard. Returns its exit code."""
    meta = meta or {}
    state = _State()
    out = sys.stdout
    started = time.monotonic()

    def on_line(stream: str, line: str) -> None:
        if stream == "stdout":
            state.stdout_lines.append(line)
            return
        stripped = line.strip()
        if view.feed_stage(state.stages, stripped):
            if live:
                _redraw(out, state, width, color)
            return
        if view.PROMPT_RE.match(stripped):
            # a password prompt must stay visible even though our pipe owns
            # the child's stderr; stdin is inherited so the answer still works
            try:
                os.write(2, (line + "\n").encode())
            except OSError:
                pass
        state.noise.append(line)

    if runner is not None:
        rc = int(runner(build_cmd(forwarded), on_line))
    else:
        proc = subprocess.Popen(build_cmd(forwarded), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, stdin=None,
                                env={**os.environ, "PYTHONUNBUFFERED": "1"},
                                text=True, encoding="utf-8", errors="replace")
        threads = []
        for pipe, name in ((proc.stdout, "stdout"), (proc.stderr, "stderr")):
            thread = threading.Thread(
                target=_pump, args=(pipe, lambda ln, n=name: on_line(n, ln)),
                daemon=True)
            thread.start()
            threads.append(thread)
        try:
            rc = proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
            for thread in threads:
                thread.join(timeout=1)
            return 130
        for thread in threads:
            thread.join(timeout=5)
    elapsed = time.monotonic() - started

    state.result = parse_result("\n".join(state.stdout_lines))
    note = ""
    if state.result is None:
        last = state.noise[-1] if state.noise else ""
        note = "no JSON result from the model layer" + (f"; last: {last}" if last else "")
    if live and state.printed_block:
        # erase the in-place checklist block, then print the frame once
        out.write(f"\x1b[{len(view.STAGE_KEYS)}A\x1b[0J")
    out.write(view.render_view(state.result, meta, state.stages, elapsed,
                               width, color, error_note=note, exit_code=rc) + "\n")
    out.flush()
    return rc
