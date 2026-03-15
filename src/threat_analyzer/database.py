from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

import psycopg
from psycopg.rows import dict_row

from .config import settings


class Database:
    def __init__(self, database_url: str | None = None, db_path: str | None = None) -> None:
        self.database_url = database_url or settings.database_url
        self.db_path = db_path or settings.db_path
        self.backend = "postgres" if self.database_url else "sqlite"
        if self.backend == "sqlite":
            path = Path(self.db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            self.db_path = str(path)

    def connect(self) -> Any:
        if self.backend == "postgres":
            return psycopg.connect(self.database_url, row_factory=dict_row)

        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        return connection
