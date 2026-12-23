"""SQLite storage. One connection guarded by a re-entrant lock: the gateway is the only writer,
and a security decision must never interleave with a half-written one."""

from __future__ import annotations

import os
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, principal TEXT NOT NULL, role TEXT NOT NULL, agent TEXT NOT NULL,
  task TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS segments(
  session TEXT NOT NULL, n INTEGER NOT NULL, origin TEXT NOT NULL, integrity TEXT NOT NULL,
  confidentiality TEXT NOT NULL, digest TEXT NOT NULL, ts REAL NOT NULL, call_id TEXT, text TEXT,
  meta TEXT NOT NULL DEFAULT '{}', PRIMARY KEY(session, n));
CREATE TABLE IF NOT EXISTS calls(
  id TEXT PRIMARY KEY, session TEXT NOT NULL, tool TEXT NOT NULL, args TEXT NOT NULL,
  outcome TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, facts TEXT NOT NULL,
  decision TEXT NOT NULL, result TEXT, warrant TEXT, said_at INTEGER);
CREATE INDEX IF NOT EXISTS calls_by_session ON calls(session, created);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, call_id TEXT NOT NULL UNIQUE, session TEXT NOT NULL, effect TEXT NOT NULL,
  policy TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
  approver TEXT, decided REAL, note TEXT, remember INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS birthmarks(
  key BLOB PRIMARY KEY, kind TEXT NOT NULL, integrity INTEGER NOT NULL, origin TEXT NOT NULL,
  session TEXT NOT NULL, first_seen REAL NOT NULL, attested_by TEXT, attested_at REAL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS secrecy(
  key BLOB PRIMARY KEY, level INTEGER NOT NULL, settled INTEGER NOT NULL, origin TEXT NOT NULL,
  session TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS tool_pins(
  tool TEXT PRIMARY KEY, digest TEXT NOT NULL, status TEXT NOT NULL, detail TEXT NOT NULL, first_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  seq INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL, session TEXT, body TEXT NOT NULL,
  prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checkpoints(
  size INTEGER PRIMARY KEY, ts REAL NOT NULL, root TEXT NOT NULL, head TEXT NOT NULL, signature TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""


class Database:
    def __init__(self, path: Path | str = ":memory:") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        self.lock = threading.RLock()
        self._depth = 0
        self._on_commit: list[Callable[[], None]] = []
        self._on_rollback: list[Callable[[], None]] = []
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """All-or-nothing. Nested use joins the outer transaction."""
        with self.lock:
            if self._depth == 0:
                self._conn.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield
            except BaseException:
                self._depth -= 1
                if self._depth == 0:
                    self._rollback()
                raise
            self._depth -= 1
            if self._depth == 0:
                try:
                    self._conn.execute("COMMIT")
                except BaseException:
                    self._rollback()
                    raise
                callbacks, self._on_commit, self._on_rollback = self._on_commit, [], []
                for callback in callbacks:
                    callback()

    def _rollback(self) -> None:
        callbacks, self._on_commit, self._on_rollback = self._on_rollback, [], []
        try:
            self._conn.execute("ROLLBACK")
        finally:
            for callback in reversed(callbacks):
                callback()

    def on_commit(self, callback: Callable[[], None]) -> None:
        """Run once the current transaction is durable (for effects outside the database)."""
        self._on_commit.append(callback)

    def on_rollback(self, callback: Callable[[], None]) -> None:
        """Undo in-memory state if the current transaction does not commit."""
        self._on_rollback.append(callback)

    def run(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.lock:
            return self._conn.execute(sql, params).rowcount

    def many(self, sql: str, rows: list[tuple[Any, ...]]) -> None:
        with self.lock:
            self._conn.executemany(sql, rows)

    def all(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self.lock:
            return self._conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self.lock:
            row: sqlite3.Row | None = self._conn.execute(sql, params).fetchone()
            return row

    def close(self) -> None:
        with self.lock:
            self._conn.close()
