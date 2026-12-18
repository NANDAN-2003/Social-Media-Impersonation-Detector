"""SQLite/PostgreSQL-backed user authentication store with salted password hashing."""

from __future__ import annotations

import logging
import re
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from werkzeug.security import check_password_hash, generate_password_hash

from services.db import DatabaseBackend

logger = logging.getLogger(__name__)

_USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


class AuthError(ValueError):
    """Raised when registration or authentication input is invalid."""


@dataclass
class User:
    """Authenticated application user."""

    user_id: str
    username: str
    created_at: float


class AuthStore:
    """Thread-safe SQLite/PostgreSQL store for user accounts and credential verification."""

    def __init__(self, db_path: Optional[Path] = None, database_url: str = "") -> None:
        self._db = DatabaseBackend(db_path=db_path, database_url=database_url)
        self._lock = threading.Lock()
        self._schema_ready = False

    def _ensure_schema(self) -> None:
        if self._schema_ready:
            return
        with self._lock:
            if self._schema_ready:
                return
            with self._db.connect() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS sentinelid_users (
                        user_id TEXT PRIMARY KEY,
                        username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        created_at DOUBLE PRECISION NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_sentinelid_users_username_lower ON sentinelid_users (LOWER(username))"
                )
                if not self._db.is_postgres:
                    legacy = conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name='users'"
                    ).fetchone()
                    if legacy:
                        try:
                            conn.execute(
                                "INSERT OR IGNORE INTO sentinelid_users (user_id, username, password_hash, created_at) "
                                "SELECT user_id, username, password_hash, created_at FROM users"
                            )
                        except Exception:
                            pass
            self._schema_ready = True

    def register(self, username: str, password: str) -> User:
        """Create a new user account with validated username and hashed password."""
        self._ensure_schema()
        clean_user = (username or "").strip()
        if not _USERNAME_RE.match(clean_user):
            raise AuthError(
                "Username must be 3–32 characters using letters, numbers, '.', '_', or '-'."
            )
        if not password or len(password) < 8:
            raise AuthError("Password must be at least 8 characters long.")
        if len(password) > 128:
            raise AuthError("Password must be at most 128 characters long.")

        user = User(
            user_id=uuid.uuid4().hex[:16],
            username=clean_user,
            created_at=time.time(),
        )
        pw_hash = generate_password_hash(password)

        with self._lock:
            try:
                with self._db.connect() as conn:
                    existing = conn.execute(
                        "SELECT 1 FROM sentinelid_users WHERE LOWER(username) = LOWER(?)",
                        (user.username,),
                    ).fetchone()
                    if existing:
                        raise AuthError("An account with that username already exists.")
                    conn.execute(
                        "INSERT INTO sentinelid_users (user_id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
                        (user.user_id, user.username, pw_hash, user.created_at),
                    )
            except AuthError:
                raise
            except (sqlite3.IntegrityError, Exception) as exc:
                msg = str(exc).lower()
                if isinstance(exc, sqlite3.IntegrityError) or "unique" in msg or "duplicate" in msg:
                    raise AuthError("An account with that username already exists.") from exc
                raise
        return user

    def authenticate(self, username: str, password: str) -> Optional[User]:
        """Verify username and password; return User on success or None."""
        clean_user = (username or "").strip()
        if not clean_user or not password:
            return None
        self._ensure_schema()
        with self._lock:
            with self._db.connect() as conn:
                row = conn.execute(
                    "SELECT user_id, username, password_hash, created_at FROM sentinelid_users WHERE LOWER(username) = LOWER(?)",
                    (clean_user,),
                ).fetchone()
        if not row:
            return None
        user_id, stored_username, pw_hash, created_at = row
        if not check_password_hash(pw_hash, password):
            return None
        return User(user_id=user_id, username=stored_username, created_at=created_at)

    def get_user(self, user_id: str) -> Optional[User]:
        """Look up a user by user_id."""
        if not user_id:
            return None
        self._ensure_schema()
        with self._lock:
            with self._db.connect() as conn:
                row = conn.execute(
                    "SELECT user_id, username, created_at FROM sentinelid_users WHERE user_id = ?",
                    (user_id,),
                ).fetchone()
        if not row:
            return None
        uid, stored_username, created_at = row
        return User(user_id=uid, username=stored_username, created_at=created_at)
