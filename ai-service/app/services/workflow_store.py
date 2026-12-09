"""Persistent SQLite storage for NexusAI security workflow executions."""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path

from app.schemas.workflow import WorkflowState


class WorkflowStore:
    """Thread-safe SQLite store for persisting and querying WorkflowState records."""

    def __init__(self, db_path: str = "./data/workflows.db") -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        parent = Path(db_path).parent
        if str(parent):
            os.makedirs(parent, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS workflow_runs (
                        workflow_id TEXT PRIMARY KEY,
                        owner_id TEXT NOT NULL,
                        finding_id TEXT,
                        idempotency_key TEXT,
                        status TEXT NOT NULL,
                        started_at TEXT NOT NULL,
                        completed_at TEXT,
                        state_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_workflow_owner_started
                    ON workflow_runs (owner_id, started_at DESC)
                    """
                )
                conn.execute(
                    """
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_owner_idem
                    ON workflow_runs (owner_id, idempotency_key)
                    WHERE idempotency_key IS NOT NULL
                    """
                )
                conn.commit()

    def save(self, state: WorkflowState) -> None:
        """Insert or update a WorkflowState record."""
        payload = state.model_dump_json()
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO workflow_runs (
                        workflow_id,
                        owner_id,
                        finding_id,
                        idempotency_key,
                        status,
                        started_at,
                        completed_at,
                        state_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(workflow_id) DO UPDATE SET
                        status = excluded.status,
                        completed_at = excluded.completed_at,
                        state_json = excluded.state_json
                    """,
                    (
                        state.workflow_id,
                        state.owner_id,
                        state.finding_id,
                        state.idempotency_key,
                        state.status.value,
                        state.started_at,
                        state.completed_at,
                        payload,
                    ),
                )
                conn.commit()

    def get_for_owner(self, workflow_id: str, owner_id: str) -> WorkflowState | None:
        """Return a WorkflowState by workflow_id only if owned by owner_id."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT state_json FROM workflow_runs
                    WHERE workflow_id = ? AND owner_id = ?
                    """,
                    (workflow_id, owner_id),
                ).fetchone()
        if not row:
            return None
        return WorkflowState.model_validate_json(row["state_json"])

    def get_by_idempotency_key(
        self, owner_id: str, idempotency_key: str
    ) -> WorkflowState | None:
        """Return a previously persisted WorkflowState for (owner_id, idempotency_key)."""
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT state_json FROM workflow_runs
                    WHERE owner_id = ? AND idempotency_key = ?
                    ORDER BY started_at DESC
                    LIMIT 1
                    """,
                    (owner_id, idempotency_key),
                ).fetchone()
        if not row:
            return None
        return WorkflowState.model_validate_json(row["state_json"])

    def list_for_owner(self, owner_id: str, limit: int = 50) -> list[WorkflowState]:
        """List recent workflow runs owned by owner_id."""
        safe_limit = max(1, min(limit, 200))
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT state_json FROM workflow_runs
                    WHERE owner_id = ?
                    ORDER BY started_at DESC
                    LIMIT ?
                    """,
                    (owner_id, safe_limit),
                ).fetchall()
        return [WorkflowState.model_validate_json(row["state_json"]) for row in rows]

