"""SQLite persistence for audit logs and the active firewall policy (stdlib sqlite3, no ORM)."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.models import FirewallPolicy

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    direction TEXT NOT NULL,
    decision TEXT NOT NULL,
    enforced_decision TEXT NOT NULL DEFAULT 'ALLOW',
    risk_score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    owasp_tags TEXT NOT NULL,
    reasons TEXT NOT NULL,
    prompt_sha256 TEXT,
    raw_prompt TEXT,
    sanitized_prompt TEXT,
    details TEXT NOT NULL,
    pii_count INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL NOT NULL DEFAULT 0,
    client_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs (created_at);
CREATE INDEX IF NOT EXISTS idx_audit_decision ON audit_logs (decision);
CREATE TABLE IF NOT EXISTS policy_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""

_JSON_COLUMNS = ("owasp_tags", "reasons", "details")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # One shared connection guarded by a lock: SQLite serialises writes anyway and the
        # workload (one insert per request) is tiny.
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ policy
    def load_policy(self) -> FirewallPolicy | None:
        with self._lock:
            row = self._conn.execute("SELECT policy FROM policy_config WHERE id = 1").fetchone()
        if row is None:
            return None
        try:
            return FirewallPolicy.model_validate_json(row["policy"])
        except ValueError:
            return None

    def save_policy(self, policy: FirewallPolicy) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO policy_config (id, policy, updated_at) VALUES (1, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET policy = excluded.policy, updated_at = excluded.updated_at",
                (policy.model_dump_json(), _now()),
            )
            self._conn.commit()

    # ------------------------------------------------------------------ audit logs
    def add_log(self, record: dict[str, Any]) -> int:
        row = dict(record)
        row.setdefault("created_at", _now())
        for col in _JSON_COLUMNS:
            row[col] = json.dumps(row.get(col) or ([] if col != "details" else {}), ensure_ascii=False)
        cols = [
            "created_at", "endpoint", "direction", "decision", "enforced_decision", "risk_score", "severity", "owasp_tags",
            "reasons", "prompt_sha256", "raw_prompt", "sanitized_prompt", "details", "pii_count",
            "latency_ms", "client_id",
        ]
        values = [row.get(c) for c in cols]
        with self._lock:
            cur = self._conn.execute(
                f"INSERT INTO audit_logs ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})",
                values,
            )
            self._conn.commit()
            return int(cur.lastrowid)

    @staticmethod
    def _row_to_dict(row: sqlite3.Row, include_details: bool) -> dict[str, Any]:
        data = dict(row)
        for col in _JSON_COLUMNS:
            if col in data and data[col] is not None:
                data[col] = json.loads(data[col])
        if not include_details:
            data.pop("details", None)
        return data

    def list_logs(
        self,
        *,
        decision: str | None = None,
        severity: str | None = None,
        direction: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = []
        params: list[Any] = []
        if decision:
            where.append("decision = ?")
            params.append(decision.upper())
        if severity:
            where.append("severity = ?")
            params.append(severity.lower())
        if direction:
            where.append("direction = ?")
            params.append(direction.lower())
        if search:
            where.append("(sanitized_prompt LIKE ? ESCAPE '\\' OR reasons LIKE ? ESCAPE '\\')")
            escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.extend([f"%{escaped}%", f"%{escaped}%"])
        clause = f"WHERE {' AND '.join(where)}" if where else ""
        with self._lock:
            total = self._conn.execute(f"SELECT COUNT(*) FROM audit_logs {clause}", params).fetchone()[0]
            rows = self._conn.execute(
                f"SELECT * FROM audit_logs {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        return [self._row_to_dict(r, include_details=False) for r in rows], int(total)

    def get_log(self, log_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM audit_logs WHERE id = ?", (log_id,)).fetchone()
        return self._row_to_dict(row, include_details=True) if row else None

    def purge_logs(self, older_than_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).isoformat()
        with self._lock:
            cur = self._conn.execute("DELETE FROM audit_logs WHERE created_at < ?", (cutoff,))
            self._conn.commit()
            return cur.rowcount

    def stats(self, hours: int = 24) -> dict[str, Any]:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        with self._lock:
            rows = self._conn.execute(
                "SELECT created_at, direction, decision, severity, owasp_tags, pii_count, latency_ms "
                "FROM audit_logs WHERE created_at >= ?",
                (since,),
            ).fetchall()

        decisions = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
        severities = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        owasp: dict[str, int] = {}
        hourly: dict[str, dict[str, int]] = {}
        pii_total = 0
        latencies: list[float] = []
        inbound = 0

        for r in rows:
            decisions[r["decision"]] = decisions.get(r["decision"], 0) + 1
            severities[r["severity"]] = severities.get(r["severity"], 0) + 1
            for tag in json.loads(r["owasp_tags"]):
                owasp[tag] = owasp.get(tag, 0) + 1
            pii_total += r["pii_count"] or 0
            latencies.append(r["latency_ms"] or 0.0)
            if r["direction"] == "inbound":
                inbound += 1
            bucket = r["created_at"][:13] + ":00"
            slot = hourly.setdefault(bucket, {"ALLOW": 0, "REDACT": 0, "BLOCK": 0})
            slot[r["decision"]] = slot.get(r["decision"], 0) + 1

        total = len(rows)
        latencies.sort()
        return {
            "window_hours": hours,
            "total_events": total,
            "inbound_events": inbound,
            "decisions": decisions,
            "block_rate": round(decisions["BLOCK"] / total, 3) if total else 0.0,
            "severities": severities,
            "owasp": dict(sorted(owasp.items())),
            "pii_items_redacted": pii_total,
            "avg_latency_ms": round(sum(latencies) / total, 3) if total else 0.0,
            "p95_latency_ms": round(latencies[min(total - 1, int(0.95 * total))], 3) if total else 0.0,
            "timeline": [{"hour": k, **v} for k, v in sorted(hourly.items())],
        }
