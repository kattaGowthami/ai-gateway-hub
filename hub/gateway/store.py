"""Task state on disk, so a gateway restart does not reset budgets, taint or closed tasks."""
import asyncio
import json
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path

KEEP_SECONDS = 7 * 24 * 3600


@dataclass
class Task:
    llm_calls: int = 0
    tool_calls: int = 0
    tokens: int = 0  # used, plus reserved by calls that are still running
    closed: bool = False
    quarantine: bool = False  # clean retry: withhold everything customers wrote
    tainted: set[str] = field(default_factory=set)  # agents that have seen untrusted text
    changed: set[tuple[str, str]] = field(default_factory=set)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, compare=False)


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.execute("CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated REAL NOT NULL)")
        self.db.execute("DELETE FROM tasks WHERE updated < ?", (time.time() - KEEP_SECONDS,))
        self.live: dict[str, Task] = {}  # open tasks; one object each, so its lock is shared

    def get(self, task_id: str) -> Task | None:
        if task_id not in self.live:
            row = self.db.execute("SELECT data FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not row:
                return None
            data = json.loads(row[0])
            task = Task(**{**data, "tainted": set(data["tainted"]), "changed": {tuple(c) for c in data["changed"]}})
            if task.closed:
                return task
            self.live[task_id] = task
        return self.live[task_id]

    def create(self, task_id: str, retry_of: Task | None = None) -> bool:
        """False if the id was used before. A retry keeps what the first try spent and changed."""
        if self.get(task_id):
            return False
        self.live[task_id] = Task(
            llm_calls=retry_of.llm_calls, tool_calls=retry_of.tool_calls, tokens=retry_of.tokens,
            changed=set(retry_of.changed), quarantine=True) if retry_of else Task()
        self.save(task_id)
        return True

    def save(self, task_id: str) -> None:
        t = self.live[task_id]
        data = {"llm_calls": t.llm_calls, "tool_calls": t.tool_calls, "tokens": t.tokens, "closed": t.closed,
                "quarantine": t.quarantine,
                "tainted": sorted(t.tainted), "changed": sorted(t.changed)}
        self.db.execute("INSERT OR REPLACE INTO tasks VALUES (?, ?, ?)", (task_id, json.dumps(data), time.time()))

    def close(self, task_id: str) -> None:
        if task_id in self.live or self.get(task_id):
            if task_id in self.live:
                self.live[task_id].closed = True
                self.save(task_id)
                del self.live[task_id]
