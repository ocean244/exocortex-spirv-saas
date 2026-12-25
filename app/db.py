from __future__ import annotations

import os
import re
import sqlite3
import sys
import tempfile
import time
from contextlib import contextmanager
from typing import Any, Iterator

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:  # pragma: no cover
    psycopg = None
    dict_row = None


SCHEMA_SQLITE = (
    """
    CREATE TABLE IF NOT EXISTS orders (
        order_id INTEGER PRIMARY KEY AUTOINCREMENT,
        order_code TEXT NOT NULL UNIQUE,
        provider TEXT NOT NULL,
        external_order_id TEXT NOT NULL UNIQUE,
        payment_intent_id TEXT NOT NULL DEFAULT '',
        customer_email TEXT NOT NULL DEFAULT '',
        tier TEXT NOT NULL,
        amount_cents INTEGER NOT NULL,
        currency TEXT NOT NULL,
        quota_granted INTEGER NOT NULL,
        key_id INTEGER,
        key_prefix TEXT NOT NULL DEFAULT '',
        payment_status TEXT NOT NULL,
        claim_ciphertext TEXT,
        claim_expires_utc INTEGER NOT NULL,
        claimed_utc INTEGER,
        email_status TEXT NOT NULL DEFAULT 'PENDING',
        created_utc INTEGER NOT NULL,
        updated_utc INTEGER NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        key_id INTEGER PRIMARY KEY AUTOINCREMENT,
        label TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        quota_limit INTEGER NOT NULL,
        quota_used INTEGER NOT NULL DEFAULT 0,
        order_id INTEGER,
        created_utc INTEGER NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS webhook_events (
        provider TEXT NOT NULL,
        event_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        received_utc INTEGER NOT NULL,
        processing_status TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (provider, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_runs (
        run_id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp_utc INTEGER NOT NULL,
        key_id INTEGER NOT NULL,
        source_type TEXT NOT NULL,
        source_label TEXT NOT NULL,
        target_env TEXT NOT NULL,
        total_spv INTEGER NOT NULL,
        valid_count INTEGER NOT NULL,
        invalid_count INTEGER NOT NULL,
        duration_ms REAL NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id INTEGER NOT NULL,
        artifact_uri TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        valid INTEGER NOT NULL,
        exit_code INTEGER NOT NULL,
        cfg_blocks INTEGER NOT NULL,
        cfg_edges INTEGER NOT NULL,
        diagnostic TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_orders_pi ON orders (payment_intent_id);",
    "CREATE INDEX IF NOT EXISTS idx_runs_key ON audit_runs (key_id, run_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_run ON audit_findings (run_id);",
)

SCHEMA_POSTGRES = (
    """
    CREATE TABLE IF NOT EXISTS orders (
        order_id BIGSERIAL PRIMARY KEY,
        order_code TEXT NOT NULL UNIQUE,
        provider TEXT NOT NULL,
        external_order_id TEXT NOT NULL UNIQUE,
        payment_intent_id TEXT NOT NULL DEFAULT '',
        customer_email TEXT NOT NULL DEFAULT '',
        tier TEXT NOT NULL,
        amount_cents INTEGER NOT NULL,
        currency TEXT NOT NULL,
        quota_granted INTEGER NOT NULL,
        key_id BIGINT,
        key_prefix TEXT NOT NULL DEFAULT '',
        payment_status TEXT NOT NULL,
        claim_ciphertext TEXT,
        claim_expires_utc BIGINT NOT NULL,
        claimed_utc BIGINT,
        email_status TEXT NOT NULL DEFAULT 'PENDING',
        created_utc BIGINT NOT NULL,
        updated_utc BIGINT NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS api_keys (
        key_id BIGSERIAL PRIMARY KEY,
        label TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        quota_limit INTEGER NOT NULL,
        quota_used INTEGER NOT NULL DEFAULT 0,
        order_id BIGINT,
        created_utc BIGINT NOT NULL,
        revoked INTEGER NOT NULL DEFAULT 0
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS webhook_events (
        provider TEXT NOT NULL,
        event_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        received_utc BIGINT NOT NULL,
        processing_status TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (provider, event_id)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_runs (
        run_id BIGSERIAL PRIMARY KEY,
        timestamp_utc BIGINT NOT NULL,
        key_id BIGINT NOT NULL,
        source_type TEXT NOT NULL,
        source_label TEXT NOT NULL,
        target_env TEXT NOT NULL,
        total_spv INTEGER NOT NULL,
        valid_count INTEGER NOT NULL,
        invalid_count INTEGER NOT NULL,
        duration_ms DOUBLE PRECISION NOT NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_findings (
        id BIGSERIAL PRIMARY KEY,
        run_id BIGINT NOT NULL REFERENCES audit_runs(run_id) ON DELETE CASCADE,
        artifact_uri TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        valid INTEGER NOT NULL,
        exit_code INTEGER NOT NULL,
        cfg_blocks INTEGER NOT NULL,
        cfg_edges INTEGER NOT NULL,
        diagnostic TEXT NOT NULL
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_orders_pi ON orders (payment_intent_id);",
    "CREATE INDEX IF NOT EXISTS idx_runs_key ON audit_runs (key_id, run_id);",
    "CREATE INDEX IF NOT EXISTS idx_findings_run ON audit_findings (run_id);",
)


def _clean_database_url(raw_url: str) -> str:
    cleaned = (raw_url or "").strip()
    cleaned = re.sub(r"^psql\s+", "", cleaned)
    if (cleaned.startswith("'") and cleaned.endswith("'")) or (
        cleaned.startswith('"') and cleaned.endswith('"')
    ):
        cleaned = cleaned[1:-1].strip()
    return cleaned


def _resolve_fallback_sqlite_path() -> str:
    preferred = "/srv/data/audit_ledger.db"
    try:
        os.makedirs(os.path.dirname(preferred), exist_ok=True)
        probe = os.path.join(os.path.dirname(preferred), ".write_probe")
        with open(probe, "wb") as f:
            f.write(b"1")
        os.unlink(probe)
        return preferred
    except OSError:
        return os.path.join(tempfile.gettempdir(), "exocortex_audit_ledger.db")


class Transaction:
    def __init__(self, conn: Any, is_postgres: bool) -> None:
        self._conn = conn
        self.is_postgres = is_postgres

    @property
    def for_update(self) -> str:
        return " FOR UPDATE" if self.is_postgres else ""

    def _adapt(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.is_postgres else sql

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        q = self._adapt(sql)
        if self.is_postgres:
            cur = self._conn.cursor()
            cur.execute(q, params)
            return cur
        return self._conn.execute(q, params)

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        cur = self.execute(sql, params)
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        cur = self.execute(sql, params)
        return [dict(r) for r in cur.fetchall()]


class Database:
    def __init__(self, database_url: str) -> None:
        cleaned = _clean_database_url(database_url)
        self.database_url = cleaned
        self.fallback_warning = ""

        if cleaned.startswith(("postgres://", "postgresql://")):
            if psycopg is None:
                raise RuntimeError("psycopg package required for PostgreSQL DATABASE_URL")
            self.is_postgres = True
            self.sqlite_path = ""
        elif cleaned.startswith("sqlite:///"):
            self.is_postgres = False
            raw_path = cleaned[len("sqlite:///") :]
            self.sqlite_path = os.path.abspath(raw_path)
            os.makedirs(os.path.dirname(self.sqlite_path), exist_ok=True)
        else:
            self.is_postgres = False
            self.sqlite_path = _resolve_fallback_sqlite_path()
            self.database_url = f"sqlite:///{self.sqlite_path}"
            self.fallback_warning = (
                "Unsupported DATABASE_URL scheme; running on ephemeral SQLite fallback. "
                "Set DATABASE_URL to a valid postgresql:// URI."
            )
            sys.stderr.write(f"[DB_WARN] {self.fallback_warning}\n")

    def _connect(self) -> Any:
        if self.is_postgres:
            return psycopg.connect(
                self.database_url,
                autocommit=False,
                row_factory=dict_row,
                connect_timeout=20,
            )
        conn = sqlite3.connect(
            self.sqlite_path,
            timeout=15.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def tx(self) -> Iterator[Transaction]:
        conn = self._connect()
        try:
            if not self.is_postgres:
                conn.execute("BEGIN IMMEDIATE;")
            t = Transaction(conn, self.is_postgres)
            yield t
            if self.is_postgres:
                conn.commit()
            else:
                conn.execute("COMMIT;")
        except Exception:
            try:
                if self.is_postgres:
                    conn.rollback()
                elif conn.in_transaction:
                    conn.execute("ROLLBACK;")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        stmts = SCHEMA_POSTGRES if self.is_postgres else SCHEMA_SQLITE
        attempts = 4 if self.is_postgres else 1
        last_exc: Exception | None = None
        for idx in range(1, attempts + 1):
            try:
                with self.tx() as t:
                    for ddl in stmts:
                        t.execute(ddl)
                return
            except Exception as exc:
                last_exc = exc
                if idx < attempts:
                    sys.stderr.write(
                        f"[DB_INIT_RETRY] attempt={idx}/{attempts} err={type(exc).__name__}: {exc}\n"
                    )
                    time.sleep(3.0)
        assert last_exc is not None
        raise last_exc

    def ping(self) -> bool:
        with self.tx() as t:
            row = t.fetchone("SELECT 1 AS ok")
            return bool(row and row.get("ok") == 1)
