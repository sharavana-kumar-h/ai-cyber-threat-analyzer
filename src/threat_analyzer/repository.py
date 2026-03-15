from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone

from .config import settings
from .database import Database
from .migrations import run_migrations
from .models import AnalystUser, ThreatAnalysisRequest, ThreatAnalysisResponse, UserRole
from .security import hash_password


@dataclass(slots=True)
class StoredCase:
    case_id: str
    created_at: str
    summary: str
    threat_type: str
    severity: str
    risk_score: float
    status: str
    confidence: float


class ThreatAnalysisRepository:
    def __init__(self, db_path: str | None = None, database_url: str | None = None) -> None:
        self.database = Database(database_url=database_url, db_path=db_path)
        self.backend = self.database.backend
        self._initialize()

    def _initialize(self) -> None:
        with self.database.connect() as connection:
            run_migrations(connection, self.backend)
            self._bootstrap_admin(connection)

    def _bootstrap_admin(self, connection: object) -> None:
        row = self._fetchone(
            connection,
            "SELECT user_id FROM users WHERE username = ?",
            "SELECT user_id FROM users WHERE username = %s",
            (settings.admin_username.lower(),),
        )
        if row is not None:
            return
        self._execute(
            connection,
            """
            INSERT INTO users (username, full_name, role, password_hash, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            """
            INSERT INTO users (username, full_name, role, password_hash, created_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                settings.admin_username.lower(),
                settings.admin_full_name,
                UserRole.admin.value,
                hash_password(settings.admin_password),
                datetime.now(timezone.utc).isoformat(),
            ),
        )

    def save(self, request: ThreatAnalysisRequest, response: ThreatAnalysisResponse) -> None:
        created_at = datetime.now(timezone.utc).isoformat()
        with self.database.connect() as connection:
            self._execute(
                connection,
                """
                INSERT INTO analyses (
                    case_id, created_at, request_json, response_json, summary,
                    threat_type, severity, risk_score, status, confidence
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    created_at=excluded.created_at,
                    request_json=excluded.request_json,
                    response_json=excluded.response_json,
                    summary=excluded.summary,
                    threat_type=excluded.threat_type,
                    severity=excluded.severity,
                    risk_score=excluded.risk_score,
                    status=excluded.status,
                    confidence=excluded.confidence
                """,
                """
                INSERT INTO analyses (
                    case_id, created_at, request_json, response_json, summary,
                    threat_type, severity, risk_score, status, confidence
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT(case_id) DO UPDATE SET
                    created_at=EXCLUDED.created_at,
                    request_json=EXCLUDED.request_json,
                    response_json=EXCLUDED.response_json,
                    summary=EXCLUDED.summary,
                    threat_type=EXCLUDED.threat_type,
                    severity=EXCLUDED.severity,
                    risk_score=EXCLUDED.risk_score,
                    status=EXCLUDED.status,
                    confidence=EXCLUDED.confidence
                """,
                (
                    response.case_id,
                    created_at,
                    request.model_dump_json(),
                    response.model_dump_json(),
                    response.summary,
                    response.classification.threat_type.value,
                    response.classification.severity.value,
                    response.risk_assessment.score,
                    response.status,
                    response.confidence_metrics.get("overall_confidence", 0.0),
                ),
            )

    def list_cases(self, limit: int = 25) -> list[StoredCase]:
        with self.database.connect() as connection:
            rows = self._fetchall(
                connection,
                """
                SELECT case_id, created_at, summary, threat_type, severity, risk_score, status, confidence
                FROM analyses
                ORDER BY created_at DESC
                LIMIT ?
                """,
                """
                SELECT case_id, created_at, summary, threat_type, severity, risk_score, status, confidence
                FROM analyses
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (limit,),
            )
        return [StoredCase(**self._row_to_dict(row)) for row in rows]

    def get_case(self, case_id: str) -> tuple[ThreatAnalysisRequest, ThreatAnalysisResponse] | None:
        with self.database.connect() as connection:
            row = self._fetchone(
                connection,
                "SELECT request_json, response_json FROM analyses WHERE case_id = ?",
                "SELECT request_json, response_json FROM analyses WHERE case_id = %s",
                (case_id,),
            )
        if row is None:
            return None
        record = self._row_to_dict(row)
        request = ThreatAnalysisRequest.model_validate(json.loads(record["request_json"]))
        response = ThreatAnalysisResponse.model_validate(json.loads(record["response_json"]))
        return request, response

    def add_comment(self, case_id: str, author: str, body: str) -> int:
        created_at = datetime.now(timezone.utc).isoformat()
        with self.database.connect() as connection:
            if self.backend == "postgres":
                row = self._fetchone(
                    connection,
                    "",
                    """
                    INSERT INTO comments (case_id, author, body, created_at)
                    VALUES (%s, %s, %s, %s)
                    RETURNING comment_id
                    """,
                    (case_id, author, body, created_at),
                )
                return int(self._row_to_dict(row)["comment_id"])

            cursor = connection.execute(
                """
                INSERT INTO comments (case_id, author, body, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (case_id, author, body, created_at),
            )
            return int(cursor.lastrowid)

    def list_comments(self, case_id: str) -> list[dict[str, object]]:
        with self.database.connect() as connection:
            rows = self._fetchall(
                connection,
                """
                SELECT comment_id, case_id, author, body, created_at
                FROM comments
                WHERE case_id = ?
                ORDER BY created_at DESC
                """,
                """
                SELECT comment_id, case_id, author, body, created_at
                FROM comments
                WHERE case_id = %s
                ORDER BY created_at DESC
                """,
                (case_id,),
            )
        return [self._row_to_dict(row) for row in rows]

    def create_user(self, username: str, full_name: str, password_hash: str, role: UserRole = UserRole.analyst) -> AnalystUser:
        created_at = datetime.now(timezone.utc).isoformat()
        with self.database.connect() as connection:
            if self.backend == "postgres":
                row = self._fetchone(
                    connection,
                    "",
                    """
                    INSERT INTO users (username, full_name, role, password_hash, created_at)
                    VALUES (%s, %s, %s, %s, %s)
                    RETURNING user_id
                    """,
                    (username.lower(), full_name, role.value, password_hash, created_at),
                )
                user_id = int(self._row_to_dict(row)["user_id"])
            else:
                cursor = connection.execute(
                    """
                    INSERT INTO users (username, full_name, role, password_hash, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (username.lower(), full_name, role.value, password_hash, created_at),
                )
                user_id = int(cursor.lastrowid)
        return self.get_user_by_id(user_id)

    def get_user_by_username(self, username: str) -> dict[str, object] | None:
        with self.database.connect() as connection:
            row = self._fetchone(
                connection,
                """
                SELECT user_id, username, full_name, role, password_hash, created_at
                FROM users
                WHERE username = ?
                """,
                """
                SELECT user_id, username, full_name, role, password_hash, created_at
                FROM users
                WHERE username = %s
                """,
                (username.lower(),),
            )
        return None if row is None else self._row_to_dict(row)

    def get_user_by_id(self, user_id: int) -> AnalystUser:
        with self.database.connect() as connection:
            row = self._fetchone(
                connection,
                """
                SELECT user_id, username, full_name, role, created_at
                FROM users
                WHERE user_id = ?
                """,
                """
                SELECT user_id, username, full_name, role, created_at
                FROM users
                WHERE user_id = %s
                """,
                (user_id,),
            )
        if row is None:
            raise ValueError("User not found.")
        return AnalystUser.model_validate(self._row_to_dict(row))

    def revoke_token(self, jti: str) -> None:
        revoked_at = datetime.now(timezone.utc).isoformat()
        with self.database.connect() as connection:
            self._execute(
                connection,
                """
                INSERT OR IGNORE INTO revoked_tokens (jti, revoked_at)
                VALUES (?, ?)
                """,
                """
                INSERT INTO revoked_tokens (jti, revoked_at)
                VALUES (%s, %s)
                ON CONFLICT (jti) DO NOTHING
                """,
                (jti, revoked_at),
            )

    def is_token_revoked(self, jti: str) -> bool:
        with self.database.connect() as connection:
            row = self._fetchone(
                connection,
                "SELECT revoked_token_id FROM revoked_tokens WHERE jti = ?",
                "SELECT revoked_token_id FROM revoked_tokens WHERE jti = %s",
                (jti,),
            )
        return row is not None

    def list_users(self) -> list[AnalystUser]:
        with self.database.connect() as connection:
            rows = self._fetchall(
                connection,
                """
                SELECT user_id, username, full_name, role, created_at
                FROM users
                ORDER BY created_at ASC
                """,
                """
                SELECT user_id, username, full_name, role, created_at
                FROM users
                ORDER BY created_at ASC
                """,
                (),
            )
        return [AnalystUser.model_validate(self._row_to_dict(row)) for row in rows]

    def update_user_role(self, user_id: int, role: UserRole) -> AnalystUser:
        with self.database.connect() as connection:
            self._execute(
                connection,
                "UPDATE users SET role = ? WHERE user_id = ?",
                "UPDATE users SET role = %s WHERE user_id = %s",
                (role.value, user_id),
            )
        return self.get_user_by_id(user_id)

    def delete_case(self, case_id: str) -> None:
        with self.database.connect() as connection:
            self._execute(
                connection,
                "DELETE FROM comments WHERE case_id = ?",
                "DELETE FROM comments WHERE case_id = %s",
                (case_id,),
            )
            self._execute(
                connection,
                "DELETE FROM analyses WHERE case_id = ?",
                "DELETE FROM analyses WHERE case_id = %s",
                (case_id,),
            )

    def _execute(self, connection: object, sqlite_sql: str, postgres_sql: str, params: tuple[object, ...]) -> None:
        if self.backend == "postgres":
            with connection.cursor() as cursor:
                cursor.execute(postgres_sql, params)
            return
        connection.execute(sqlite_sql, params)

    def _fetchone(self, connection: object, sqlite_sql: str, postgres_sql: str, params: tuple[object, ...]) -> object | None:
        if self.backend == "postgres":
            with connection.cursor() as cursor:
                cursor.execute(postgres_sql, params)
                return cursor.fetchone()
        return connection.execute(sqlite_sql, params).fetchone()

    def _fetchall(self, connection: object, sqlite_sql: str, postgres_sql: str, params: tuple[object, ...]) -> list[object]:
        if self.backend == "postgres":
            with connection.cursor() as cursor:
                cursor.execute(postgres_sql, params)
                return cursor.fetchall()
        return connection.execute(sqlite_sql, params).fetchall()

    @staticmethod
    def _row_to_dict(row: object) -> dict[str, object]:
        if row is None:
            return {}
        return dict(row)
