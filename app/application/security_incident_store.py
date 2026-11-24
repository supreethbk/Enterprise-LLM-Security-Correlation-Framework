from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from uuid import uuid4


_ALLOWED_RISK_LEVELS = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "UNASSESSED",
}

_ALLOWED_SOURCES = {
    "run",
    "employee_chat",
    "analyze_events",
}


class SecurityIncidentStore:
    """Persist security analyses in a separate SQLite database."""

    def __init__(
        self,
        database_path: str | Path | None = None,
    ) -> None:
        configured_path = database_path or os.getenv(
            "SECURITY_INCIDENT_DATABASE_PATH",
            "data/security_incidents.sqlite3",
        )

        self.database_path = Path(configured_path)
        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        self._initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a database connection and always close it."""

        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
            isolation_level=None,
        )

        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")

        try:
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as db:
            db.execute("PRAGMA journal_mode = WAL")

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS security_incidents (
                    incident_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    finding_count INTEGER NOT NULL,
                    event_count INTEGER NOT NULL,
                    risk_score REAL,
                    risk_level TEXT NOT NULL,
                    incident_type TEXT,
                    summary TEXT,
                    attack_stages_json TEXT NOT NULL,
                    indicators_json TEXT NOT NULL,
                    analysis_json TEXT NOT NULL
                )
                """
            )

            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_security_incidents_created
                ON security_incidents(created_at DESC)
                """
            )

            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_security_incidents_risk
                ON security_incidents(risk_level, created_at DESC)
                """
            )

            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_security_incidents_source
                ON security_incidents(source, created_at DESC)
                """
            )

            db.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_security_incidents_session
                ON security_incidents(session_id)
                """
            )

    @staticmethod
    def _validate_text(
        value: str,
        field: str,
        maximum: int = 256,
    ) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(
                f"{field} must be a non-empty string"
            )

        cleaned = value.strip()

        if len(cleaned) > maximum:
            raise ValueError(
                f"{field} exceeds {maximum} characters"
            )

        return cleaned

    @staticmethod
    def _json_default(value: Any) -> Any:
        if hasattr(value, "model_dump"):
            return value.model_dump(mode="json")

        if hasattr(value, "isoformat"):
            return value.isoformat()

        if hasattr(value, "value"):
            return value.value

        raise TypeError(
            f"Object of type {type(value).__name__} "
            "is not JSON serializable"
        )

    @staticmethod
    def _extract_summary(
        analysis: dict[str, Any],
    ) -> dict[str, Any]:

        findings = analysis.get("findings") or []
        risks = analysis.get("risk_results") or []
        analysts = analysis.get("analyst_results") or []
        normalized = analysis.get("normalized_events") or []

        valid_risks = [
            item
            for item in risks
            if isinstance(item, dict)
            and isinstance(
                item.get("risk_score"),
                (int, float),
            )
        ]

        primary_risk = max(
            valid_risks,
            key=lambda item: float(
                item.get("risk_score", 0)
            ),
            default={},
        )

        primary_analyst = (
            analysts[0]
            if analysts and isinstance(analysts[0], dict)
            else {}
        )

        primary_finding = (
            findings[0]
            if findings and isinstance(findings[0], dict)
            else {}
        )

        stages: list[str] = []
        indicators: list[str] = []

        for finding in findings:
            if not isinstance(finding, dict):
                continue

            stages.extend(
                str(value)
                for value in finding.get(
                    "attack_stages",
                    [],
                )
            )

            indicators.extend(
                str(value)
                for value in finding.get(
                    "security_indicators",
                    [],
                )
            )

        for risk in risks:
            if not isinstance(risk, dict):
                continue

            stages.extend(
                str(value)
                for value in risk.get(
                    "attack_stages",
                    [],
                )
            )

            indicators.extend(
                str(value)
                for value in risk.get(
                    "security_indicators",
                    [],
                )
            )

        for event in normalized:
            if not isinstance(event, dict):
                continue

            metadata = event.get("metadata")

            if isinstance(metadata, dict):
                indicator = metadata.get(
                    "security_indicator"
                )

                if isinstance(indicator, str) and indicator:
                    indicators.append(indicator)

        unique_stages = list(dict.fromkeys(stages))
        unique_indicators = list(dict.fromkeys(indicators))

        risk_level = str(
            primary_risk.get(
                "risk_level",
                "UNASSESSED",
            )
        ).upper()

        if risk_level not in _ALLOWED_RISK_LEVELS:
            risk_level = "UNASSESSED"

        if findings:
            status = "FINDING"
        elif unique_indicators:
            status = "OBSERVATION"
        else:
            status = "NO_FINDING"

        incident_type = primary_analyst.get(
            "incident_type"
        )

        summary = primary_analyst.get("summary")

        if not isinstance(summary, str) or not summary:
            summary = primary_finding.get("finding")

        if not isinstance(summary, str) or not summary:
            summary = (
                "Security analysis completed without "
                "a correlated finding."
            )

        raw_score = primary_risk.get("risk_score")

        risk_score = (
            float(raw_score)
            if isinstance(raw_score, (int, float))
            else None
        )

        return {
            "status": status,
            "finding_count": len(findings),
            "event_count": len(normalized),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "incident_type": (
                incident_type
                if isinstance(incident_type, str)
                else None
            ),
            "summary": summary[:2000],
            "attack_stages": unique_stages,
            "security_indicators": unique_indicators,
        }

    def append_incident(
        self,
        *,
        session_id: str,
        user_id: str,
        source: str,
        scenario: str,
        analysis: dict[str, Any],
        generated_event_count: int | None = None,
    ) -> dict[str, Any]:

        session_id = self._validate_text(
            session_id,
            "session_id",
        )

        user_id = self._validate_text(
            user_id,
            "user_id",
        )

        source = self._validate_text(
            source,
            "source",
            40,
        )

        scenario = self._validate_text(
            scenario,
            "scenario",
            160,
        )

        if source not in _ALLOWED_SOURCES:
            raise ValueError(
                "Unsupported incident source"
            )

        if not isinstance(analysis, dict):
            raise ValueError(
                "analysis must be a dictionary"
            )

        if generated_event_count is not None:
            if (
                not isinstance(generated_event_count, int)
                or isinstance(generated_event_count, bool)
                or generated_event_count < 0
            ):
                raise ValueError(
                    "generated_event_count must be "
                    "a non-negative integer"
                )

        summary = self._extract_summary(analysis)

        analysis_json = json.dumps(
            analysis,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
            default=self._json_default,
        )

        now = datetime.now(timezone.utc).isoformat()
        incident_id = str(uuid4())

        event_count = summary["event_count"]

        if generated_event_count is not None:
            event_count = max(
                event_count,
                generated_event_count,
            )

        values = (
            incident_id,
            session_id,
            user_id,
            source,
            scenario,
            now,
            summary["status"],
            summary["finding_count"],
            event_count,
            summary["risk_score"],
            summary["risk_level"],
            summary["incident_type"],
            summary["summary"],
            json.dumps(
                summary["attack_stages"],
                ensure_ascii=False,
            ),
            json.dumps(
                summary["security_indicators"],
                ensure_ascii=False,
            ),
            analysis_json,
        )

        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")

            try:
                db.execute(
                    """
                    INSERT INTO security_incidents (
                        incident_id,
                        session_id,
                        user_id,
                        source,
                        scenario,
                        created_at,
                        status,
                        finding_count,
                        event_count,
                        risk_score,
                        risk_level,
                        incident_type,
                        summary,
                        attack_stages_json,
                        indicators_json,
                        analysis_json
                    )
                    VALUES (
                        ?, ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?, ?, ?
                    )
                    """,
                    values,
                )

            except Exception:
                db.rollback()
                raise

            else:
                db.commit()

        return {
            "incident_id": incident_id,
            "session_id": session_id,
            "source": source,
            "scenario": scenario,
            "created_at": now,
            **summary,
            "event_count": event_count,
        }

    @staticmethod
    def _public_row(
        row: sqlite3.Row,
    ) -> dict[str, Any]:

        return {
            "incident_id": row["incident_id"],
            "session_id": row["session_id"],
            "user_id": row["user_id"],
            "source": row["source"],
            "scenario": row["scenario"],
            "created_at": row["created_at"],
            "status": row["status"],
            "finding_count": row["finding_count"],
            "event_count": row["event_count"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "incident_type": row["incident_type"],
            "summary": row["summary"],
            "attack_stages": json.loads(
                row["attack_stages_json"]
            ),
            "security_indicators": json.loads(
                row["indicators_json"]
            ),
        }

    def list_incidents(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        risk_level: str | None = None,
        source: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:

        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= 200
        ):
            raise ValueError(
                "limit must be between 1 and 200"
            )

        if (
            not isinstance(offset, int)
            or isinstance(offset, bool)
            or offset < 0
        ):
            raise ValueError(
                "offset must be non-negative"
            )

        clauses: list[str] = []
        parameters: list[Any] = []

        if risk_level:
            level = risk_level.strip().upper()

            if level not in _ALLOWED_RISK_LEVELS:
                raise ValueError(
                    "Invalid risk_level filter"
                )

            clauses.append("risk_level = ?")
            parameters.append(level)

        if source:
            source_value = source.strip()

            if source_value not in _ALLOWED_SOURCES:
                raise ValueError(
                    "Invalid source filter"
                )

            clauses.append("source = ?")
            parameters.append(source_value)

        if status:
            status_value = status.strip().upper()

            if status_value not in {
                "FINDING",
                "OBSERVATION",
                "NO_FINDING",
            }:
                raise ValueError(
                    "Invalid status filter"
                )

            clauses.append("status = ?")
            parameters.append(status_value)

        where_sql = (
            f"WHERE {' AND '.join(clauses)}"
            if clauses
            else ""
        )

        with self._connect() as db:
            total = db.execute(
                f"""
                SELECT COUNT(*) AS total
                FROM security_incidents
                {where_sql}
                """,
                parameters,
            ).fetchone()["total"]

            rows = db.execute(
                f"""
                SELECT *
                FROM security_incidents
                {where_sql}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                [*parameters, limit, offset],
            ).fetchall()

        return {
            "total": int(total),
            "limit": limit,
            "offset": offset,
            "items": [
                self._public_row(row)
                for row in rows
            ],
        }

    def get_incident(
        self,
        incident_id: str,
    ) -> dict[str, Any] | None:

        incident_id = self._validate_text(
            incident_id,
            "incident_id",
        )

        with self._connect() as db:
            row = db.execute(
                """
                SELECT *
                FROM security_incidents
                WHERE incident_id = ?
                """,
                (incident_id,),
            ).fetchone()

        if row is None:
            return None

        result = self._public_row(row)
        result["analysis"] = json.loads(
            row["analysis_json"]
        )

        return result

    def get_summary(self) -> dict[str, Any]:

        with self._connect() as db:
            total = db.execute(
                """
                SELECT COUNT(*) AS count
                FROM security_incidents
                """
            ).fetchone()["count"]

            grouped = db.execute(
                """
                SELECT risk_level, COUNT(*) AS count
                FROM security_incidents
                GROUP BY risk_level
                """
            ).fetchall()

            statuses = db.execute(
                """
                SELECT status, COUNT(*) AS count
                FROM security_incidents
                GROUP BY status
                """
            ).fetchall()

            latest = db.execute(
                """
                SELECT MAX(created_at) AS latest
                FROM security_incidents
                """
            ).fetchone()["latest"]

        by_level = {
            level: 0
            for level in sorted(_ALLOWED_RISK_LEVELS)
        }

        by_level.update({
            row["risk_level"]: int(row["count"])
            for row in grouped
        })

        by_status = {
            "FINDING": 0,
            "OBSERVATION": 0,
            "NO_FINDING": 0,
        }

        by_status.update({
            row["status"]: int(row["count"])
            for row in statuses
        })

        return {
            "total_incidents": int(total),
            "by_risk_level": by_level,
            "by_status": by_status,
            "latest_created_at": latest,
        }