from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import settings
from .database import Database


@dataclass(frozen=True, slots=True)
class Migration:
    name: str
    sqlite_sql: str
    postgres_sql: str


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        name="001_initial_schema",
        sqlite_sql="""
        CREATE TABLE IF NOT EXISTS analyses (
            case_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            request_json TEXT NOT NULL,
            response_json TEXT NOT NULL,
            summary TEXT NOT NULL,
            threat_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            risk_score REAL NOT NULL,
            status TEXT NOT NULL,
            confidence REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS comments (
            comment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(case_id) REFERENCES analyses(case_id)
        );
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """,
        postgres_sql="""
        CREATE TABLE IF NOT EXISTS analyses (
            case_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            request_json TEXT NOT NULL,
            response_json TEXT NOT NULL,
            summary TEXT NOT NULL,
            threat_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            risk_score DOUBLE PRECISION NOT NULL,
            status TEXT NOT NULL,
            confidence DOUBLE PRECISION NOT NULL
        );
        CREATE TABLE IF NOT EXISTS comments (
            comment_id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            case_id TEXT NOT NULL,
            author TEXT NOT NULL,
            body TEXT NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(case_id) REFERENCES analyses(case_id)
        );
        CREATE TABLE IF NOT EXISTS users (
            user_id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        """,
    ),
    Migration(
        name="002_roles_and_jwt_revocation",
        sqlite_sql="""
        CREATE TABLE IF NOT EXISTS revoked_tokens (
            revoked_token_id INTEGER PRIMARY KEY AUTOINCREMENT,
            jti TEXT NOT NULL UNIQUE,
            revoked_at TEXT NOT NULL
        );
        """,
        postgres_sql="""
        CREATE TABLE IF NOT EXISTS revoked_tokens (
            revoked_token_id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            jti TEXT NOT NULL UNIQUE,
            revoked_at TEXT NOT NULL
        );
        """,
    ),
)


def _schema_migrations_sql(backend: str) -> str:
    if backend == "postgres":
        return """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            name TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
        """
    return """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        name TEXT PRIMARY KEY,
        applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """


def run_migrations(connection: Any, backend: str) -> None:
    connection.execute(_schema_migrations_sql(backend))
    applied_rows = connection.execute("SELECT name FROM schema_migrations").fetchall()
    applied = {row["name"] for row in applied_rows}

    for migration in MIGRATIONS:
        if migration.name in applied:
            continue
        sql = migration.postgres_sql if backend == "postgres" else migration.sqlite_sql
        if backend == "postgres":
            with connection.cursor() as cursor:
                cursor.execute(sql)
                if migration.name == "002_roles_and_jwt_revocation":
                    _ensure_role_column(cursor, backend)
                cursor.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (migration.name,))
        else:
            connection.executescript(sql)
            if migration.name == "002_roles_and_jwt_revocation":
                _ensure_role_column(connection, backend)
            connection.execute("INSERT INTO schema_migrations (name) VALUES (?)", (migration.name,))


def _ensure_role_column(executor: Any, backend: str) -> None:
    if backend == "postgres":
        executor.execute(
            """
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'analyst'
            """
        )
        return

    columns = {row["name"] for row in executor.execute("PRAGMA table_info(users)").fetchall()}
    if "role" not in columns:
        executor.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'analyst'")


def get_migration_state(database: Database) -> list[str]:
    with database.connect() as connection:
        rows = connection.execute("SELECT name FROM schema_migrations ORDER BY name").fetchall()
        return [row["name"] for row in rows]


def migrate_database(database: Database) -> list[str]:
    with database.connect() as connection:
        run_migrations(connection, database.backend)
        rows = connection.execute("SELECT name FROM schema_migrations ORDER BY name").fetchall()
        return [row["name"] for row in rows]


if __name__ == "__main__":
    database = Database(database_url=settings.database_url, db_path=settings.db_path)
    applied = migrate_database(database)
    timestamp = datetime.now(timezone.utc).isoformat()
    print(f"{timestamp} applied migrations: {', '.join(applied)}")
