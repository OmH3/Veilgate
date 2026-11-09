"""A tiny pseudo-terminal driver for an interactive Claude Code session (Windows ConPTY through pywinpty): read what the terminal shows, wait for text,
send keys, always kill the child. The escape character is built with chr(27): a backslash escape written through a tool can arrive decoded."""

import queue
import re
import threading
import time
from pathlib import Path

from winpty import PtyProcess

ESC = chr(27)
ANSI = re.compile(ESC + r"(?:\[[0-?]*[ -/]*[@-~]|\][^" + chr(7) + ESC + r"]*(?:" + chr(7) + "|" + ESC + r"\\)|[@-Z\\-_])")


def squeeze(text: str) -> str:
    return "".join(text.lower().split())


def clean(text: str) -> str:
    """The text with terminal control sequences removed (what a person would read, roughly)."""
    return ANSI.sub("", text).replace("\r", "")


class Session:
    def __init__(self, argv: list[str], cwd: Path, env: dict[str, str], log: Path, rows: int = 45, cols: int = 150) -> None:
        self.log = log
        self.chunks: queue.Queue[str] = queue.Queue()
        self.text = ""
        self.process = PtyProcess.spawn(argv, cwd=str(cwd), env=env, dimensions=(rows, cols))
        self.reader = threading.Thread(target=self._pump, daemon=True)
        self.reader.start()

    def _pump(self) -> None:
        while True:
            try:
                data = self.process.read(4096)
            except (EOFError, OSError):
                return
            if data:
                self.chunks.put(data)

    def drain(self) -> None:
        while True:
            try:
                self.text += clean(self.chunks.get_nowait())
            except queue.Empty:
                return

    def wait_for(self, patterns: list[str], timeout: float, since: int = 0) -> str | None:
        """Wait until any of the patterns (case-insensitive substrings) appears after offset `since`; returns the pattern, or None on timeout."""
        end = time.time() + timeout
        while time.time() < end:
            self.drain()
            squeezed = squeeze(self.text[since:])  # the screen text loses its spaces (cursor moves), so compare without any whitespace
            for pattern in patterns:
                if squeeze(pattern) in squeezed:
                    return pattern
            time.sleep(0.25)
        self.drain()
        return None

    def send(self, keys: str) -> None:
        self.process.write(keys)

    def settle(self, quiet: float = 1.5, limit: float = 20.0) -> None:
        """Wait until the terminal has produced nothing new for `quiet` seconds."""
        end, last = time.time() + limit, len(self.text)
        quiet_since = time.time()
        while time.time() < end:
            time.sleep(0.25)
            self.drain()
            if len(self.text) != last:
                last, quiet_since = len(self.text), time.time()
            elif time.time() - quiet_since >= quiet:
                return

    def save(self) -> None:
        self.log.write_text(self.text, encoding="utf-8")

    def close(self) -> None:
        try:
            if self.process.isalive():
                self.process.terminate(force=True)
        except Exception:  # noqa: BLE001 - best effort: the goal is only that no child is left running
            pass
        self.save()
