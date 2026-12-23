"""Run the suite against PostgreSQL by setting PROMPTWALL_TEST_PG_URL to a server URL whose user
may create databases, e.g. postgresql://promptwall:pwtest@localhost:55432/promptwall

Each test then gets a fresh, empty database (exposed as PROMPTWALL_TEST_DATABASE_URL), which is
dropped afterwards. Without the variable, tests use SQLite files in tmp_path.

The trained intent model (600 MB of RAM) is off, except in test_intent_model.py. Run everything with
it by setting INTENT_ENABLED=true.
"""
from __future__ import annotations

import os
import secrets
from collections.abc import Iterator

import pytest

os.environ.setdefault("INTENT_ENABLED", "false")  # before app.config reads the environment

PG_ADMIN_URL = os.environ.get("PROMPTWALL_TEST_PG_URL", "")


@pytest.fixture(autouse=True)
def _database_per_test(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    if not PG_ADMIN_URL:
        monkeypatch.delenv("PROMPTWALL_TEST_DATABASE_URL", raising=False)
        yield
        return
    import psycopg

    name = "pw_test_" + secrets.token_hex(6)
    with psycopg.connect(PG_ADMIN_URL, autocommit=True) as conn:
        conn.execute(f'CREATE DATABASE "{name}"')
    url = PG_ADMIN_URL.rsplit("/", 1)[0] + "/" + name
    monkeypatch.setenv("PROMPTWALL_TEST_DATABASE_URL", url)
    try:
        yield
    finally:
        with psycopg.connect(PG_ADMIN_URL, autocommit=True) as conn:
            conn.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
