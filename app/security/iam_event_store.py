
"""Persistent server-side storage for trusted IAM authentication events.

Events are generated internally. Client-submitted metadata and source fields
are never used to establish provenance.

HMAC-SHA256 chaining detects record modification, deletion, reordering and
replay when the integrity key and checkpoint remain protected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional
from uuid import uuid4


GENESIS_HMAC = "0" * 64

EVENT_COLUMNS = (
    "event_id",
    "timestamp",
    "session_id",
    "user_id",
    "component",
    "event_type",
    "action",
    "severity",
    "metadata_json",
    "trusted",
    "sequence_number",
    "previous_hmac",
)


class IAMEventStore:
    """SQLite-backed IAM event store with HMAC chain verification."""

    def __init__(
        self,
        database_path: str | Path,
        *,
        integrity_secret: str | bytes | None = None,
        checkpoint_client: Any | None = None,
    ):
        self.database_path = Path(database_path)
        self.checkpoint_client = checkpoint_client

        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self._secret = self._load_integrity_secret(
            integrity_secret
        )

        self._initialize()

    # --------------------------------------------------
    # INTEGRITY KEY
    # --------------------------------------------------

    def _load_integrity_secret(
        self,
        integrity_secret: str | bytes | None,
    ) -> bytes:
        """Load an explicitly configured key or a local development key."""

        secret = integrity_secret

        if secret is None:
            secret = os.getenv("IAM_EVENT_INTEGRITY_SECRET")

        if secret is None:
            key_path = Path(
                str(self.database_path) + ".integrity.key"
            )

            if key_path.exists():
                secret = key_path.read_bytes()
            else:
                generated = secrets.token_bytes(32)

                try:
                    with key_path.open("xb") as key_file:
                        key_file.write(generated)
                    secret = generated

                    try:
                        key_path.chmod(0o600)
                    except OSError:
                        pass

                except FileExistsError:
                    secret = key_path.read_bytes()

        if isinstance(secret, str):
            secret = secret.encode("utf-8")

        if not isinstance(secret, bytes) or len(secret) < 32:
            raise ValueError(
                "IAM event integrity secret must contain "
                "at least 32 bytes"
            )

        return secret

    # --------------------------------------------------
    # DATABASE CONNECTION
    # --------------------------------------------------

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open, commit/rollback and always close a connection."""

        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
        )

        connection.row_factory = sqlite3.Row

        try:
            connection.execute("PRAGMA foreign_keys = ON")
            yield connection
            connection.commit()

        except Exception:
            connection.rollback()
            raise

        finally:
            connection.close()

    # --------------------------------------------------
    # CANONICAL EVENT INTEGRITY
    # --------------------------------------------------

    @staticmethod
    def _canonical_payload(
        event: Dict[str, Any],
        sequence_number: int,
        previous_hmac: str,
    ) -> bytes:
        """Serialize event fields deterministically for HMAC calculation."""

        payload = {
            "event_id": event["event_id"],
            "timestamp": event["timestamp"],
            "session_id": event["session_id"],
            "user_id": event["user_id"],
            "component": event["component"],
            "event_type": event["event_type"],
            "action": event["action"],
            "severity": event["severity"],
            "metadata_json": event["metadata_json"],
            "trusted": event["trusted"],
            "sequence_number": sequence_number,
            "previous_hmac": previous_hmac,
        }

        return json.dumps(
            payload,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")

    def _calculate_hmac(
        self,
        event: Dict[str, Any],
        sequence_number: int,
        previous_hmac: str,
    ) -> str:
        payload = self._canonical_payload(
            event,
            sequence_number,
            previous_hmac,
        )

        return hmac.new(
            self._secret,
            payload,
            hashlib.sha256,
        ).hexdigest()

    # --------------------------------------------------
    # DATABASE INITIALIZATION AND MIGRATION
    # --------------------------------------------------

    def _initialize(self) -> None:
        """Create tables and migrate the existing event schema."""

        with self._connect() as db:

            db.execute("""
                CREATE TABLE IF NOT EXISTS iam_security_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    user_id TEXT,
                    component TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    trusted INTEGER NOT NULL DEFAULT 1
                        CHECK (trusted IN (0, 1))
                )
            """)

            columns = {
                row["name"]
                for row in db.execute(
                    "PRAGMA table_info(iam_security_events)"
                ).fetchall()
            }

            migrations = {
                "sequence_number": (
                    "ALTER TABLE iam_security_events "
                    "ADD COLUMN sequence_number INTEGER"
                ),
                "previous_hmac": (
                    "ALTER TABLE iam_security_events "
                    "ADD COLUMN previous_hmac TEXT"
                ),
                "event_hmac": (
                    "ALTER TABLE iam_security_events "
                    "ADD COLUMN event_hmac TEXT"
                ),
            }

            for column, statement in migrations.items():
                if column not in columns:
                    db.execute(statement)

            db.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_iam_events_user_timestamp
                ON iam_security_events(user_id, timestamp)
            """)

            db.execute("""
                CREATE INDEX IF NOT EXISTS
                idx_iam_events_session
                ON iam_security_events(session_id)
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS iam_event_integrity_state (
                    state_id INTEGER PRIMARY KEY CHECK (state_id = 1),
                    last_sequence INTEGER NOT NULL,
                    last_hmac TEXT NOT NULL
                )
            """)

            state = db.execute(
                """
                SELECT last_sequence, last_hmac
                FROM iam_event_integrity_state
                WHERE state_id = 1
                """
            ).fetchone()

            rows = db.execute(
                """
                SELECT *
                FROM iam_security_events
                ORDER BY timestamp ASC, event_id ASC
                """
            ).fetchall()

            if state is None:
                if rows:
                    self._migrate_legacy_events(db, rows)
                else:
                    db.execute(
                        """
                        INSERT INTO iam_event_integrity_state (
                            state_id,
                            last_sequence,
                            last_hmac
                        )
                        VALUES (1, 0, ?)
                        """,
                        (GENESIS_HMAC,),
                    )

            else:
                self._check_schema_integrity(db)

    def _migrate_legacy_events(
        self,
        db: sqlite3.Connection,
        rows: list[sqlite3.Row],
    ) -> None:
        """Create an initial chain for legacy events."""

        previous_hmac = GENESIS_HMAC
        sequence_number = 0

        for row in rows:
            sequence_number += 1

            event = {
                "event_id": row["event_id"],
                "timestamp": row["timestamp"],
                "session_id": row["session_id"],
                "user_id": row["user_id"],
                "component": row["component"],
                "event_type": row["event_type"],
                "action": row["action"],
                "severity": row["severity"],
                "metadata_json": row["metadata_json"],
                "trusted": row["trusted"],
            }

            event_hmac = self._calculate_hmac(
                event,
                sequence_number,
                previous_hmac,
            )

            db.execute(
                """
                UPDATE iam_security_events
                SET sequence_number = ?,
                    previous_hmac = ?,
                    event_hmac = ?
                WHERE event_id = ?
                """,
                (
                    sequence_number,
                    previous_hmac,
                    event_hmac,
                    event["event_id"],
                ),
            )

            previous_hmac = event_hmac

        db.execute(
            """
            INSERT INTO iam_event_integrity_state (
                state_id,
                last_sequence,
                last_hmac
            )
            VALUES (1, ?, ?)
            """,
            (sequence_number, previous_hmac),
        )

    @staticmethod
    def _check_schema_integrity(
        db: sqlite3.Connection,
    ) -> None:
        """Reject incomplete or inconsistent integrity metadata."""

        incomplete = db.execute(
            """
            SELECT COUNT(*) AS total
            FROM iam_security_events
            WHERE sequence_number IS NULL
               OR previous_hmac IS NULL
               OR event_hmac IS NULL
            """
        ).fetchone()["total"]

        if incomplete:
            raise RuntimeError(
                "IAM event store contains events without integrity data"
            )

    # --------------------------------------------------
    # LOCAL AND EXTERNAL CHECKPOINT RECONCILIATION
    # --------------------------------------------------

    def _verify_local_integrity_db(
        self,
        db: sqlite3.Connection,
    ) -> bool:
        """Verify the complete local HMAC chain using an existing DB connection."""

        rows = db.execute(
            """
            SELECT *
            FROM iam_security_events
            ORDER BY sequence_number ASC
            """
        ).fetchall()

        state = db.execute(
            """
            SELECT last_sequence, last_hmac
            FROM iam_event_integrity_state
            WHERE state_id = 1
            """
        ).fetchone()

        if state is None:
            return False

        previous_hmac = GENESIS_HMAC
        expected_sequence = 1
        seen_event_ids: set[str] = set()

        for row in rows:
            if row["event_id"] in seen_event_ids:
                return False

            seen_event_ids.add(row["event_id"])

            if row["sequence_number"] != expected_sequence:
                return False

            if row["previous_hmac"] != previous_hmac:
                return False

            if row["trusted"] != 1:
                return False

            try:
                metadata = json.loads(row["metadata_json"])
            except (TypeError, json.JSONDecodeError):
                return False

            if not isinstance(metadata, dict):
                return False

            event = {
                "event_id": row["event_id"],
                "timestamp": row["timestamp"],
                "session_id": row["session_id"],
                "user_id": row["user_id"],
                "component": row["component"],
                "event_type": row["event_type"],
                "action": row["action"],
                "severity": row["severity"],
                "metadata_json": row["metadata_json"],
                "trusted": row["trusted"],
            }

            expected_hmac = self._calculate_hmac(
                event,
                expected_sequence,
                previous_hmac,
            )

            stored_hmac = row["event_hmac"]

            if not isinstance(stored_hmac, str):
                return False

            if not hmac.compare_digest(
                stored_hmac,
                expected_hmac,
            ):
                return False

            previous_hmac = expected_hmac
            expected_sequence += 1

        actual_last_sequence = expected_sequence - 1

        if state["last_sequence"] != actual_last_sequence:
            return False

        stored_head_hmac = state["last_hmac"]

        if not isinstance(stored_head_hmac, str):
            return False

        return hmac.compare_digest(
            stored_head_hmac,
            previous_hmac,
        )

    @staticmethod
    def _valid_hmac(value: Any) -> bool:
        return (
            isinstance(value, str)
            and re.fullmatch(r"[0-9a-f]{64}", value) is not None
        )

    @staticmethod
    def _valid_sequence(value: Any) -> bool:
        return (
            isinstance(value, int)
            and not isinstance(value, bool)
            and value >= 0
        )

    def _get_local_head(
        self,
        db: sqlite3.Connection,
    ) -> tuple[int, str]:

        state = db.execute(
            """
            SELECT last_sequence, last_hmac
            FROM iam_event_integrity_state
            WHERE state_id = 1
            """
        ).fetchone()

        if state is None:
            raise RuntimeError(
                "IAM event integrity state is missing"
            )

        sequence = state["last_sequence"]
        event_hmac = state["last_hmac"]

        if not self._valid_sequence(sequence):
            raise RuntimeError(
                "Local IAM checkpoint sequence is invalid"
            )

        if not self._valid_hmac(event_hmac):
            raise RuntimeError(
                "Local IAM checkpoint HMAC is invalid"
            )

        return sequence, event_hmac

    def _reconcile_external_checkpoint(
        self,
        db: sqlite3.Connection,
    ) -> None:
        """Reconcile a prepared remote transition with the verified local head."""

        if self.checkpoint_client is None:
            return

        if not self._verify_local_integrity_db(db):
            raise RuntimeError(
                "Local IAM event integrity verification failed"
            )

        local_sequence, local_hmac = self._get_local_head(db)

        remote = self.checkpoint_client.get_checkpoint()

        if not isinstance(remote, dict):
            raise RuntimeError(
                "External checkpoint response is malformed"
            )


        committed_sequence = remote.get("committed_sequence")
        committed_hmac = remote.get("committed_hmac")
        pending_sequence = remote.get("pending_sequence")
        pending_hmac = remote.get("pending_hmac")
        pending_previous_hmac = remote.get(
            "pending_previous_hmac"
        )

        # Validate committed checkpoint values.
        if not self._valid_sequence(committed_sequence):
            raise RuntimeError(
                "External committed sequence is invalid"
            )

        if not self._valid_hmac(committed_hmac):
            raise RuntimeError(
                "External committed HMAC is invalid"
            )

        # Explicit type narrowing for Pylance.
        if (
            not isinstance(committed_sequence, int)
            or isinstance(committed_sequence, bool)
            or not isinstance(committed_hmac, str)
        ):
            raise RuntimeError(
                "External committed checkpoint types are invalid"
            )

        pending_values = (
            pending_sequence,
            pending_hmac,
            pending_previous_hmac,
        )

        if all(value is None for value in pending_values):
            pending_exists = False

        elif any(value is None for value in pending_values):
            raise RuntimeError(
                "External pending checkpoint is incomplete"
            )

        else:
            # Validate pending checkpoint values.
            if not self._valid_sequence(pending_sequence):
                raise RuntimeError(
                    "External pending sequence is invalid"
                )

            if not self._valid_hmac(pending_hmac):
                raise RuntimeError(
                    "External pending HMAC is invalid"
                )

            if not self._valid_hmac(pending_previous_hmac):
                raise RuntimeError(
                    "External pending previous HMAC is invalid"
                )

            # Explicit type narrowing.
            if (
                not isinstance(pending_sequence, int)
                or isinstance(pending_sequence, bool)
                or not isinstance(pending_hmac, str)
                or not isinstance(pending_previous_hmac, str)
            ):
                raise RuntimeError(
                    "External pending checkpoint types are invalid"
                )

            if pending_sequence != committed_sequence + 1:
                raise RuntimeError(
                    "External pending sequence is inconsistent"
                )

            if not hmac.compare_digest(
                pending_previous_hmac,
                committed_hmac,
            ):
                raise RuntimeError(
                    "External pending chain link is inconsistent"
                )

            pending_exists = True

        # No pending operation: both committed heads must match exactly.
        if not pending_exists:
            if (
                local_sequence == committed_sequence
                and hmac.compare_digest(
                    local_hmac,
                    committed_hmac,
                )
            ):
                return

            raise RuntimeError(
                "Local and external IAM checkpoints do not match"
            )

        # Local transaction did not commit. Abort the remote pending state.
        if (
            local_sequence == committed_sequence
            and hmac.compare_digest(
                local_hmac,
                committed_hmac,
            )
        ):
            self.checkpoint_client.abort(
                sequence=pending_sequence,
                event_hmac=pending_hmac,
            )
            return

        # Local transaction committed. Complete the remote commit.
        if (
            local_sequence == pending_sequence
            and hmac.compare_digest(
                local_hmac,
                pending_hmac,
            )
        ):
            self.checkpoint_client.commit(
                sequence=pending_sequence,
                event_hmac=pending_hmac,
            )
            return

        raise RuntimeError(
            "Local IAM head matches neither the committed nor pending "
            "external checkpoint"
        )

        # Local transaction did not commit. Abort the remote pending state.
        if (
            local_sequence == committed_sequence
            and hmac.compare_digest(
                local_hmac,
                committed_hmac,
            )
        ):
            self.checkpoint_client.abort(
                sequence=pending_sequence,
                event_hmac=pending_hmac,
            )
            return

        # Local transaction committed. Complete the remote commit.
        if (
            local_sequence == pending_sequence
            and hmac.compare_digest(
                local_hmac,
                pending_hmac,
            )
        ):
            self.checkpoint_client.commit(
                sequence=pending_sequence,
                event_hmac=pending_hmac,
            )
            return

        raise RuntimeError(
            "Local IAM head matches neither the committed nor pending "
            "external checkpoint"
        )

    # --------------------------------------------------
    # APPEND AUTHENTICATION EVENT
    # --------------------------------------------------

    def append_authentication_event(
        self,
        *,
        action: str,
        session_id: str,
        user_id: Optional[str],
        severity: str,
    ) -> Dict[str, Any]:
        """Create and persist one internally generated login event."""

        if action not in {"login_success", "login_failed"}:
            raise ValueError(
                f"Unsupported authentication event action: {action}"
            )

        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("A valid session_id is required")

        if user_id is not None and (
            not isinstance(user_id, str) or not user_id.strip()
        ):
            raise ValueError(
                "user_id must be a non-empty string or None"
            )

        if severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("Invalid event severity")

        event = {
            "event_id": str(uuid4()),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "user_id": user_id,
            "component": "identity",
            "event_type": "authentication",
            "action": action,
            "severity": severity,
            "metadata": {
                "authentication_method": "password"
            },
        }

        metadata_json = json.dumps(
            event["metadata"],
            separators=(",", ":"),
            sort_keys=True,
        )

        prepared_sequence: int | None = None
        prepared_hmac: str | None = None

        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")

            if not self._verify_local_integrity_db(db):
                raise RuntimeError(
                    "IAM event integrity verification failed before append"
                )

            self._reconcile_external_checkpoint(db)

            last_sequence, previous_hmac = self._get_local_head(db)
            sequence_number = last_sequence + 1

            stored_event = {
                **event,
                "metadata_json": metadata_json,
                "trusted": 1,
            }

            event_hmac = self._calculate_hmac(
                stored_event,
                sequence_number,
                previous_hmac,
            )

            if self.checkpoint_client is not None:
                self.checkpoint_client.prepare(
                    expected_sequence=last_sequence,
                    expected_hmac=previous_hmac,
                    new_sequence=sequence_number,
                    new_hmac=event_hmac,
                )

                prepared_sequence = sequence_number
                prepared_hmac = event_hmac

            db.execute(
                """
                INSERT INTO iam_security_events (
                    event_id,
                    timestamp,
                    session_id,
                    user_id,
                    component,
                    event_type,
                    action,
                    severity,
                    metadata_json,
                    trusted,
                    sequence_number,
                    previous_hmac,
                    event_hmac
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (
                    event["event_id"],
                    event["timestamp"],
                    event["session_id"],
                    event["user_id"],
                    event["component"],
                    event["event_type"],
                    event["action"],
                    event["severity"],
                    metadata_json,
                    sequence_number,
                    previous_hmac,
                    event_hmac,
                ),
            )

            db.execute(
                """
                UPDATE iam_event_integrity_state
                SET last_sequence = ?,
                    last_hmac = ?
                WHERE state_id = 1
                """,
                (sequence_number, event_hmac),
            )

        # Local commit has completed. A failed remote commit leaves
        # the pending transition for reconciliation on the next operation.
        if self.checkpoint_client is not None:
            try:
                self.checkpoint_client.commit(
                    sequence=prepared_sequence,
                    event_hmac=prepared_hmac,
                )
            except Exception as exc:
                raise RuntimeError(
                    "Local IAM event committed, but external checkpoint "
                    "commit failed; reconciliation is required"
                ) from exc

        return event

    # --------------------------------------------------
    # INTEGRITY VERIFICATION
    # --------------------------------------------------

    def verify_integrity(self) -> bool:
        """Verify the local HMAC chain and reconcile the external checkpoint."""

        try:
            with self._connect() as db:
                db.execute("BEGIN IMMEDIATE")

                if not self._verify_local_integrity_db(db):
                    return False

                self._reconcile_external_checkpoint(db)
                return True

        except (
            sqlite3.Error,
            TypeError,
            ValueError,
            KeyError,
            AttributeError,
            RuntimeError,
            OSError,
        ):
            return False

    # --------------------------------------------------
    # READ TRUSTED EVENTS
    # --------------------------------------------------

    def get_trusted_events_for_user(
        self,
        user_id: str,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Return internally generated events for one known account."""

        if not isinstance(user_id, str) or not user_id.strip():
            raise ValueError("A valid user_id is required")

        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or limit < 1
            or limit > 10000
        ):
            raise ValueError(
                "limit must be between 1 and 10000"
            )

        if not self.verify_integrity():
            raise RuntimeError(
                "IAM event integrity verification failed"
            )

        with self._connect() as db:
            rows = db.execute(
                """
                SELECT
                    event_id,
                    timestamp,
                    session_id,
                    user_id,
                    component,
                    event_type,
                    action,
                    severity,
                    metadata_json
                FROM iam_security_events
                WHERE trusted = 1
                  AND user_id = ?
                ORDER BY sequence_number ASC
                LIMIT ?
                """,
                (user_id, limit),
            ).fetchall()

        events: List[Dict[str, Any]] = []

        for row in rows:
            events.append({
                "event_id": row["event_id"],
                "timestamp": row["timestamp"],
                "session_id": row["session_id"],
                "user_id": row["user_id"],
                "component": row["component"],
                "event_type": row["event_type"],
                "action": row["action"],
                "severity": row["severity"],
                "metadata": json.loads(row["metadata_json"]),
            })

        return events

    # --------------------------------------------------
    # EVENT COUNT
    # --------------------------------------------------

    def count_events(self) -> int:
        """Return the number of internally stored IAM events."""

        if not self.verify_integrity():
            raise RuntimeError(
                "IAM event integrity verification failed"
            )

        with self._connect() as db:
            row = db.execute(
                """
                SELECT COUNT(*) AS event_count
                FROM iam_security_events
                WHERE trusted = 1
                """
            ).fetchone()

        return int(row["event_count"])
