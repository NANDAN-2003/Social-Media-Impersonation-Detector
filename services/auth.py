"""SQLite-backed user authentication store with salted password hashing."""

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
    """Thread-safe SQLite store for user accounts and credential verification."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at REAL NOT NULL
                )
                """
            )

    def register(self, username: str, password: str) -> User:
        """Create a new user account with validated username and hashed password."""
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
                with self._connect() as conn:
                    conn.execute(
                        "INSERT INTO users (user_id, username, password_hash, created_at) VALUES (?, ?, ?, ?)",
                        (user.user_id, user.username, pw_hash, user.created_at),
                    )
            except sqlite3.IntegrityError as exc:
                raise AuthError("An account with that username already exists.") from exc
        return user

    def authenticate(self, username: str, password: str) -> Optional[User]:
        """Verify username and password; return User on success or None."""
        clean_user = (username or "").strip()
        if not clean_user or not password:
            return None
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT user_id, username, password_hash, created_at FROM users WHERE username = ? COLLATE NOCASE",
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
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT user_id, username, created_at FROM users WHERE user_id = ?",
                    (user_id,),
                ).fetchone()
        if not row:
            return None
        return User(user_id=row[0], username=row[1], created_at=row[2])
