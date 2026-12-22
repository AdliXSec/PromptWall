"""Thin database layer over PostgreSQL (psycopg 3, pooled) or SQLite (stdlib).

Queries are written once with ``?`` placeholders; the PostgreSQL backend rewrites them to
``%s``. Rows come back as dicts on both. Each ``tx()`` block is one transaction.
"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Sequence


class IntegrityError(Exception):
    """A unique or foreign-key constraint was violated (either backend)."""


class Tx:
    def __init__(self, cursor: Any, placeholder: str) -> None:
        self._cur = cursor
        self._ph = placeholder

    def _sql(self, sql: str) -> str:
        return sql if self._ph == "?" else sql.replace("?", self._ph)

    def all(self, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
        self._cur.execute(self._sql(sql), tuple(params))
        return [dict(r) for r in self._cur.fetchall()]

    def one(self, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
        self._cur.execute(self._sql(sql), tuple(params))
        row = self._cur.fetchone()
        return dict(row) if row is not None else None

    def run(self, sql: str, params: Sequence[Any] = ()) -> int:
        self._cur.execute(self._sql(sql), tuple(params))
        return self._cur.rowcount


class Database:
    def __init__(self, url: str | None, sqlite_path: Path) -> None:
        self.url = url or ""
        self.kind = "postgres" if self.url.startswith(("postgres://", "postgresql://")) else "sqlite"
        if self.kind == "postgres":
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool

            self._pool = ConnectionPool(
                self.url,
                min_size=1,
                max_size=10,
                kwargs={"row_factory": dict_row},
                open=True,
                name="promptwall",
            )
            self._pool.wait(timeout=30)
        else:
            sqlite_path.parent.mkdir(parents=True, exist_ok=True)
            # One shared connection guarded by a lock: SQLite serialises writes anyway.
            self._conn = sqlite3.connect(str(sqlite_path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._lock = threading.Lock()
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA foreign_keys=ON")

    @property
    def description(self) -> str:
        if self.kind == "postgres":
            from psycopg.conninfo import conninfo_to_dict

            info = conninfo_to_dict(self.url)
            return f"postgres://{info.get('host', '?')}:{info.get('port', 5432)}/{info.get('dbname', '?')}"
        return "sqlite"

    @contextmanager
    def tx(self) -> Iterator[Tx]:
        if self.kind == "postgres":
            import psycopg

            try:
                with self._pool.connection() as conn, conn.cursor() as cur:
                    yield Tx(cur, "%s")
            except psycopg.errors.IntegrityError as exc:
                raise IntegrityError(str(exc)) from exc
        else:
            with self._lock:
                cur = self._conn.cursor()
                try:
                    yield Tx(cur, "?")
                    self._conn.commit()
                except sqlite3.IntegrityError as exc:
                    self._conn.rollback()
                    raise IntegrityError(str(exc)) from exc
                except BaseException:
                    self._conn.rollback()
                    raise
                finally:
                    cur.close()

    def executescript(self, statements: list[str]) -> None:
        with self.tx() as t:
            for stmt in statements:
                t.run(stmt)

    def close(self) -> None:
        if self.kind == "postgres":
            self._pool.close()
        else:
            with self._lock:
                self._conn.close()
