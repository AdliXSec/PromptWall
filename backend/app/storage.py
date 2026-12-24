"""Persistence for workspaces (tenants), API keys, per-tenant policies, learned patterns and
audit logs, on PostgreSQL (``DATABASE_URL``) or SQLite (fallback).

Every query that touches customer data is scoped by ``tenant_id``.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.db import Database, IntegrityError
from app.models import FirewallPolicy

DEFAULT_TENANT = "default"

# Timestamps are ISO-8601 UTC strings on both backends: they sort and compare correctly as text
# and keep the two schemas identical.
_TABLES = {
    "tenants": """
        CREATE TABLE IF NOT EXISTS tenants (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT,
            created_at TEXT NOT NULL,
            disabled INTEGER NOT NULL DEFAULT 0,
            settings TEXT NOT NULL DEFAULT '{}'
        )""",
    "api_keys": """
        CREATE TABLE IF NOT EXISTS api_keys (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL REFERENCES tenants(id),
            kind TEXT NOT NULL CHECK (kind IN ('client', 'admin', 'viewer')),
            key_hash TEXT NOT NULL UNIQUE,
            prefix TEXT NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            last_used_at TEXT,
            revoked_at TEXT
        )""",
    "policies": """
        CREATE TABLE IF NOT EXISTS policies (
            tenant_id TEXT PRIMARY KEY,
            policy TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )""",
    "learned_patterns": """
        CREATE TABLE IF NOT EXISTS learned_patterns (
            tenant_id TEXT NOT NULL,
            id TEXT NOT NULL,
            sample TEXT NOT NULL,
            data TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, id)
        )""",
    "audit_logs": """
        CREATE TABLE IF NOT EXISTS audit_logs (
            id __SERIAL__,
            tenant_id TEXT NOT NULL DEFAULT 'default',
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
            latency_ms __FLOAT__ NOT NULL DEFAULT 0,
            client_id TEXT
        )""",
}
_INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_keys_tenant ON api_keys (tenant_id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_logs (tenant_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs (tenant_id, created_at)",
]

_JSON_COLUMNS = ("owasp_tags", "reasons", "details")
_LOG_COLUMNS = (
    "tenant_id", "created_at", "endpoint", "direction", "decision", "enforced_decision", "risk_score",
    "severity", "owasp_tags", "reasons", "prompt_sha256", "raw_prompt", "sanitized_prompt", "details",
    "pii_count", "latency_ms", "client_id",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, path: Path, url: str | None = None) -> None:
        self.db = Database(url, Path(path))
        serial = "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY" if self.db.kind == "postgres" else "INTEGER PRIMARY KEY AUTOINCREMENT"
        floating = "DOUBLE PRECISION" if self.db.kind == "postgres" else "REAL"
        if self.db.kind == "sqlite":
            self._migrate_legacy_sqlite()
            self._allow_viewer_keys_sqlite()
        self.db.executescript([ddl.replace("__SERIAL__", serial).replace("__FLOAT__", floating) for ddl in _TABLES.values()] + _INDEXES)
        if self.db.kind == "postgres":
            self._allow_viewer_keys_postgres()
        with self.db.tx() as t:
            t.run(
                "INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?) ON CONFLICT (id) DO NOTHING",
                (DEFAULT_TENANT, "Default workspace", _now()),
            )

    @property
    def backend(self) -> str:
        return self.db.kind

    def _migrate_legacy_sqlite(self) -> None:
        """Upgrade SQLite files created before workspaces existed (single-tenant v0.2)."""
        with self.db.tx() as t:
            tables = {r["name"] for r in t.all("SELECT name FROM sqlite_master WHERE type='table'")}
            if "audit_logs" in tables:
                cols = {r["name"] for r in t.all("PRAGMA table_info(audit_logs)")}
                if "tenant_id" not in cols:
                    t.run("ALTER TABLE audit_logs ADD COLUMN tenant_id TEXT NOT NULL DEFAULT 'default'")
                if "enforced_decision" not in cols:
                    t.run("ALTER TABLE audit_logs ADD COLUMN enforced_decision TEXT NOT NULL DEFAULT 'ALLOW'")
            if "policy_config" in tables:
                t.run(_TABLES["policies"])
                t.run(
                    "INSERT INTO policies (tenant_id, policy, updated_at) "
                    "SELECT 'default', policy, updated_at FROM policy_config WHERE id = 1 ON CONFLICT (tenant_id) DO NOTHING"
                )
                t.run("DROP TABLE policy_config")

    def _allow_viewer_keys_sqlite(self) -> None:
        """Upgrade files created before view-only keys. SQLite cannot change a CHECK, so the table is copied."""
        with self.db.tx() as t:
            old = t.one("SELECT sql FROM sqlite_master WHERE type='table' AND name='api_keys'")
            if old is None or "'viewer'" in old["sql"]:
                return
            columns = "id, tenant_id, kind, key_hash, prefix, label, created_at, last_used_at, revoked_at"
            t.run("BEGIN")  # all of it or nothing
            t.run("ALTER TABLE api_keys RENAME TO api_keys_old")
            t.run(_TABLES["api_keys"])
            t.run(f"INSERT INTO api_keys ({columns}) SELECT {columns} FROM api_keys_old")
            t.run("DROP TABLE api_keys_old")

    def _allow_viewer_keys_postgres(self) -> None:
        """Upgrade databases created before view-only keys existed."""
        with self.db.tx() as t:
            rule = t.one(
                "SELECT pg_get_constraintdef(oid) AS definition FROM pg_constraint "
                "WHERE conrelid = 'api_keys'::regclass AND conname = 'api_keys_kind_check'"
            )
            if rule and "viewer" not in rule["definition"]:
                t.run("ALTER TABLE api_keys DROP CONSTRAINT api_keys_kind_check")
                t.run("ALTER TABLE api_keys ADD CONSTRAINT api_keys_kind_check CHECK (kind IN ('client', 'admin', 'viewer'))")

    def close(self) -> None:
        self.db.close()

    # ------------------------------------------------------------------ tenants
    def create_tenant(self, tenant_id: str, name: str, email: str | None, settings: dict[str, Any]) -> dict[str, Any]:
        with self.db.tx() as t:
            t.run(
                "INSERT INTO tenants (id, name, email, created_at, settings) VALUES (?, ?, ?, ?, ?)",
                (tenant_id, name, email, _now(), json.dumps(settings)),
            )
        tenant = self.get_tenant(tenant_id)
        assert tenant is not None
        return tenant

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        with self.db.tx() as t:
            row = t.one("SELECT * FROM tenants WHERE id = ?", (tenant_id,))
        if row is None:
            return None
        row["settings"] = json.loads(row["settings"] or "{}")
        row["disabled"] = bool(row["disabled"])
        return row

    def update_tenant(self, tenant_id: str, *, name: str | None = None, settings: dict[str, Any] | None = None) -> None:
        with self.db.tx() as t:
            if name is not None:
                t.run("UPDATE tenants SET name = ? WHERE id = ?", (name, tenant_id))
            if settings is not None:
                t.run("UPDATE tenants SET settings = ? WHERE id = ?", (json.dumps(settings), tenant_id))

    def set_tenant_disabled(self, tenant_id: str, disabled: bool) -> bool:
        with self.db.tx() as t:
            return t.run("UPDATE tenants SET disabled = ? WHERE id = ?", (int(disabled), tenant_id)) > 0

    def list_tenants(self) -> list[dict[str, Any]]:
        with self.db.tx() as t:
            rows = t.all(
                "SELECT t.id, t.name, t.email, t.created_at, t.disabled, "
                "(SELECT COUNT(*) FROM audit_logs a WHERE a.tenant_id = t.id) AS events, "
                "(SELECT COUNT(*) FROM api_keys k WHERE k.tenant_id = t.id AND k.revoked_at IS NULL) AS active_keys "
                "FROM tenants t ORDER BY t.created_at DESC"
            )
        return [{**r, "disabled": bool(r["disabled"])} for r in rows]

    # ------------------------------------------------------------------ API keys
    @staticmethod
    def _key_row(row: dict[str, Any]) -> dict[str, Any]:
        row.pop("key_hash", None)
        return row

    def add_key(self, key_id: str, tenant_id: str, kind: str, key_hash: str, prefix: str, label: str) -> dict[str, Any]:
        with self.db.tx() as t:
            t.run(
                "INSERT INTO api_keys (id, tenant_id, kind, key_hash, prefix, label, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (key_id, tenant_id, kind, key_hash, prefix, label, _now()),
            )
            row = t.one("SELECT * FROM api_keys WHERE id = ?", (key_id,))
        assert row is not None
        return self._key_row(row)

    def find_key(self, key_hash: str) -> dict[str, Any] | None:
        """Active key plus whether its workspace is disabled."""
        with self.db.tx() as t:
            return t.one(
                "SELECT k.id, k.tenant_id, k.kind, k.prefix, k.last_used_at, t.disabled AS tenant_disabled "
                "FROM api_keys k JOIN tenants t ON t.id = k.tenant_id "
                "WHERE k.key_hash = ? AND k.revoked_at IS NULL",
                (key_hash,),
            )

    def touch_key(self, key_id: str) -> None:
        with self.db.tx() as t:
            t.run("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (_now(), key_id))

    def list_keys(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.db.tx() as t:
            rows = t.all(
                "SELECT * FROM api_keys WHERE tenant_id = ? ORDER BY CASE WHEN revoked_at IS NULL THEN 0 ELSE 1 END, created_at DESC",
                (tenant_id,),
            )
        return [self._key_row(r) for r in rows]

    def count_active_keys(self, tenant_id: str, kind: str) -> int:
        with self.db.tx() as t:
            row = t.one("SELECT COUNT(*) AS n FROM api_keys WHERE tenant_id = ? AND kind = ? AND revoked_at IS NULL", (tenant_id, kind))
        return int(row["n"]) if row else 0

    def revoke_key(self, tenant_id: str, key_id: str) -> dict[str, Any] | None:
        with self.db.tx() as t:
            row = t.one("SELECT * FROM api_keys WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL", (key_id, tenant_id))
            if row is None:
                return None
            t.run("UPDATE api_keys SET revoked_at = ? WHERE id = ?", (_now(), key_id))
        return self._key_row(row)

    # ------------------------------------------------------------------ policy
    def load_policy(self, tenant_id: str = DEFAULT_TENANT) -> FirewallPolicy | None:
        with self.db.tx() as t:
            row = t.one("SELECT policy FROM policies WHERE tenant_id = ?", (tenant_id,))
        if row is None:
            return None
        try:
            return FirewallPolicy.model_validate_json(row["policy"])
        except ValueError:
            return None

    def save_policy(self, policy: FirewallPolicy, tenant_id: str = DEFAULT_TENANT) -> None:
        with self.db.tx() as t:
            t.run(
                "INSERT INTO policies (tenant_id, policy, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT (tenant_id) DO UPDATE SET policy = excluded.policy, updated_at = excluded.updated_at",
                (tenant_id, policy.model_dump_json(), _now()),
            )

    # ------------------------------------------------------------------ learned patterns
    def load_learned(self, tenant_id: str) -> list[dict[str, Any]]:
        with self.db.tx() as t:
            rows = t.all("SELECT data FROM learned_patterns WHERE tenant_id = ? ORDER BY created_at, id", (tenant_id,))
        return [json.loads(r["data"]) for r in rows]

    def add_learned(self, tenant_id: str, record: dict[str, Any]) -> None:
        """Raises IntegrityError when the id already exists for this workspace."""
        with self.db.tx() as t:
            t.run(
                "INSERT INTO learned_patterns (tenant_id, id, sample, data, created_at) VALUES (?, ?, ?, ?, ?)",
                (tenant_id, record["id"], record["sample"], json.dumps(record, ensure_ascii=False), record.get("created_at") or _now()),
            )

    def delete_learned(self, tenant_id: str, pattern_id: str) -> bool:
        with self.db.tx() as t:
            return t.run("DELETE FROM learned_patterns WHERE tenant_id = ? AND id = ?", (tenant_id, pattern_id)) > 0

    def count_learned(self, tenant_id: str) -> int:
        with self.db.tx() as t:
            row = t.one("SELECT COUNT(*) AS n FROM learned_patterns WHERE tenant_id = ?", (tenant_id,))
        return int(row["n"]) if row else 0

    # ------------------------------------------------------------------ audit logs
    def add_log(self, record: dict[str, Any]) -> int:
        row = dict(record)
        row.setdefault("tenant_id", DEFAULT_TENANT)
        row.setdefault("created_at", _now())
        for col in _JSON_COLUMNS:
            row[col] = json.dumps(row.get(col) or ([] if col != "details" else {}), ensure_ascii=False)
        values = [row.get(c) for c in _LOG_COLUMNS]
        with self.db.tx() as t:
            created = t.one(
                f"INSERT INTO audit_logs ({', '.join(_LOG_COLUMNS)}) VALUES ({', '.join('?' for _ in _LOG_COLUMNS)}) RETURNING id",
                values,
            )
        assert created is not None
        return int(created["id"])

    @staticmethod
    def _row_to_dict(row: dict[str, Any], include_details: bool) -> dict[str, Any]:
        for col in _JSON_COLUMNS:
            if col in row and row[col] is not None:
                row[col] = json.loads(row[col])
        if not include_details:
            row.pop("details", None)
        return row

    def list_logs(
        self,
        tenant_id: str,
        *,
        decision: str | None = None,
        severity: str | None = None,
        direction: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[dict[str, Any]], int]:
        where: list[str] = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]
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
            # LOWER() on both sides: SQLite LIKE ignores ASCII case, PostgreSQL LIKE does not.
            where.append("(LOWER(sanitized_prompt) LIKE ? ESCAPE '\\' OR LOWER(reasons) LIKE ? ESCAPE '\\')")
            escaped = search.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.extend([f"%{escaped}%", f"%{escaped}%"])
        clause = f"WHERE {' AND '.join(where)}"
        with self.db.tx() as t:
            total = t.one(f"SELECT COUNT(*) AS n FROM audit_logs {clause}", params)
            rows = t.all(f"SELECT * FROM audit_logs {clause} ORDER BY id DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return [self._row_to_dict(r, include_details=False) for r in rows], int(total["n"]) if total else 0

    def get_log(self, tenant_id: str, log_id: int) -> dict[str, Any] | None:
        with self.db.tx() as t:
            row = t.one("SELECT * FROM audit_logs WHERE id = ? AND tenant_id = ?", (log_id, tenant_id))
        return self._row_to_dict(row, include_details=True) if row else None

    def purge_logs(self, tenant_id: str, older_than_days: int) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).isoformat()
        with self.db.tx() as t:
            return t.run("DELETE FROM audit_logs WHERE tenant_id = ? AND created_at < ?", (tenant_id, cutoff))

    def count_logs(self) -> int:
        with self.db.tx() as t:
            row = t.one("SELECT COUNT(*) AS n FROM audit_logs")
        return int(row["n"]) if row else 0

    def stats(self, tenant_id: str, hours: int = 24) -> dict[str, Any]:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        with self.db.tx() as t:
            rows = t.all(
                "SELECT created_at, direction, decision, severity, owasp_tags, pii_count, latency_ms, risk_score "
                "FROM audit_logs WHERE tenant_id = ? AND created_at >= ?",
                (tenant_id, since),
            )

        decisions = {"ALLOW": 0, "REDACT": 0, "BLOCK": 0}
        severities = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        owasp: dict[str, int] = {}
        hourly: dict[str, dict[str, int]] = {}
        pii_total = 0
        latencies: list[float] = []
        inbound = 0
        inbound_risk = 0

        for r in rows:
            decisions[r["decision"]] = decisions.get(r["decision"], 0) + 1
            severities[r["severity"]] = severities.get(r["severity"], 0) + 1
            for tag in json.loads(r["owasp_tags"]):
                owasp[tag] = owasp.get(tag, 0) + 1
            pii_total += r["pii_count"] or 0
            latencies.append(float(r["latency_ms"] or 0.0))
            if r["direction"] == "inbound":
                inbound += 1
                inbound_risk += r["risk_score"] or 0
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
            "avg_risk_score": round(inbound_risk / inbound, 1) if inbound else 0.0,
            "severities": severities,
            "owasp": dict(sorted(owasp.items())),
            "pii_items_redacted": pii_total,
            "avg_latency_ms": round(sum(latencies) / total, 3) if total else 0.0,
            "p95_latency_ms": round(latencies[min(total - 1, int(0.95 * total))], 3) if total else 0.0,
            "timeline": [{"hour": k, **v} for k, v in sorted(hourly.items())],
        }


__all__ = ["DEFAULT_TENANT", "IntegrityError", "Store"]
