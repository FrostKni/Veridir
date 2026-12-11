from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import stat
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import TYPE_CHECKING
from uuid import uuid4

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.profiles import RFC_9106_LOW_MEMORY

from veridir.clock import format_timestamp
from veridir.errors import VeridirError
from veridir.settings import Settings
from veridir.strict_json import loads_value
from veridir.workspace import Workspace

if TYPE_CHECKING:
    from fastapi import Request

SESSION_COOKIE = "veridir_session"
IDLE_SECONDS = 12 * 60 * 60
FAILURE_LIMIT = 5
BUCKET_SECONDS = 15 * 60
_HASHER = PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _timestamp(value: datetime) -> str:
    return format_timestamp(value.astimezone(UTC))


@dataclass(frozen=True)
class Session:
    id: str
    csrf_token: str
    raw_token: str | None = None


class AuthService:
    def __init__(self, settings: Settings, *, workspace: Workspace | None = None) -> None:
        self.settings = settings
        self.workspace = workspace or Workspace(settings.root, operator_root=settings.operator_root)
        self._csrf_tokens: dict[str, str] = {}
        self._csrf_lock = Lock()
        self._closed_once = False
        self._root_hash: str | None = None
        config_path = self.workspace.root / "config.json"
        descriptor = os.open(config_path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_nlink != 1
                or info.st_mode & 0o777 != 0o600
                or info.st_size > 4096
            ):
                raise VeridirError("WORKSPACE_UNSAFE", "Workspace configuration is unsafe")
            try:
                config = loads_value(os.read(descriptor, info.st_size).decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise VeridirError(
                    "WORKSPACE_UNSAFE", "Workspace configuration is invalid"
                ) from exc
        finally:
            os.close(descriptor)
        if (
            not isinstance(config, dict)
            or config.get("schema") != "veridir.workspace/1"
            or set(config) - {"schema", "auth"}
        ):
            raise VeridirError("WORKSPACE_UNSAFE", "Workspace configuration is invalid")
        configured_auth = config.get("auth")
        if configured_auth is not None:
            if (
                not isinstance(configured_auth, dict)
                or set(configured_auth) != {"root_token_argon2"}
                or not isinstance(configured_auth["root_token_argon2"], str)
            ):
                raise VeridirError("WORKSPACE_UNSAFE", "Workspace authentication is invalid")
            self._root_hash = configured_auth["root_token_argon2"]

    @classmethod
    def create_workspace(cls, settings: Settings) -> AuthService:
        return cls(
            settings, workspace=Workspace(settings.root, operator_root=settings.operator_root)
        )

    def close(self) -> None:
        if not self._closed_once:
            self.workspace.close()
            self._closed_once = True

    def __enter__(self) -> AuthService:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()

    def _assert_bootstrapped(self) -> None:
        if self._root_hash is None:
            raise RuntimeError("authentication is not configured")

    def bootstrap(self) -> str | None:
        """Return a fresh root token only while changing an unauthenticated config."""
        if self._root_hash is not None:
            return None
        token = secrets.token_urlsafe(32)
        stored_hash = _HASHER.hash(token)
        self.workspace._write_json(
            self.workspace.root / "config.json",
            {"schema": "veridir.workspace/1", "auth": {"root_token_argon2": stored_hash}},
            overwrite=True,
        )
        self._root_hash = stored_hash
        return token

    def verify_root_token(self, token: str) -> bool:
        if self._root_hash is None:
            raise RuntimeError("authentication is not configured")
        try:
            _HASHER.verify(self._root_hash, token)
        except (VerificationError, InvalidHashError, UnicodeEncodeError):
            return False
        return True

    def login(self, address: str, token: str) -> Session | None:
        self._assert_bootstrapped()
        now = self.settings.clock().astimezone(UTC)
        with self.workspace.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM login_buckets WHERE address=?", (address,)
            ).fetchone()
            if row is not None:
                started = datetime.fromisoformat(row["window_started_at"])
                locked_until = (
                    datetime.fromisoformat(row["locked_until"]) if row["locked_until"] else None
                )
                if (now - started).total_seconds() >= BUCKET_SECONDS:
                    connection.execute("DELETE FROM login_buckets WHERE address=?", (address,))
                    row = None
                elif locked_until is not None and now < locked_until:
                    raise VeridirError("LOGIN_RATE_LIMITED", "Too many login attempts")
                elif locked_until is not None:
                    connection.execute("DELETE FROM login_buckets WHERE address=?", (address,))
                    row = None
            # Full Argon2 verification runs before recording either success or failure.
            authenticated = self.verify_root_token(token)
            if not authenticated:
                failures = (row["failures"] if row is not None else 0) + 1
                locked = (
                    _timestamp(now + timedelta(seconds=BUCKET_SECONDS))
                    if failures >= FAILURE_LIMIT
                    else None
                )
                connection.execute(
                    "INSERT INTO login_buckets(address,failures,window_started_at,locked_until) "
                    "VALUES (?,?,?,?) ON CONFLICT(address) DO UPDATE SET "
                    "failures=excluded.failures,window_started_at=excluded.window_started_at,"
                    "locked_until=excluded.locked_until",
                    (address, failures, _timestamp(now), locked),
                )
                if failures < FAILURE_LIMIT:
                    return None
                # Transaction rollback would erase the fifth failed attempt and its lock.
                connection.execute("COMMIT")
                raise VeridirError("LOGIN_RATE_LIMITED", "Too many login attempts")
            connection.execute("DELETE FROM login_buckets WHERE address=?", (address,))
            raw_token = secrets.token_urlsafe(32)
            csrf = secrets.token_urlsafe(32)
            session_id = str(uuid4())
            connection.execute(
                "INSERT INTO sessions(id,token_sha256,csrf_sha256,last_seen_at,expires_at,"
                "revoked_at) VALUES (?,?,?,?,?,NULL)",
                (
                    session_id,
                    _sha256(raw_token),
                    _sha256(csrf),
                    _timestamp(now),
                    _timestamp(now + timedelta(seconds=IDLE_SECONDS)),
                ),
            )
        self._csrf_tokens[session_id] = csrf
        return Session(session_id, csrf, raw_token)

    def authenticate_session(self, raw_token: str) -> Session | None:
        now = self.settings.clock().astimezone(UTC)
        token_hash = _sha256(raw_token)
        with self.workspace.store.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM sessions WHERE token_sha256=? AND revoked_at IS NULL",
                (token_hash,),
            ).fetchone()
            if row is None or not hmac.compare_digest(row["token_sha256"], token_hash):
                return None
            if datetime.fromisoformat(row["expires_at"]) <= now:
                connection.execute(
                    "UPDATE sessions SET revoked_at=? WHERE id=?", (_timestamp(now), row["id"])
                )
                return None
            session = Session(row["id"], "")
            connection.execute(
                "UPDATE sessions SET last_seen_at=?,expires_at=? WHERE id=?",
                (
                    _timestamp(now),
                    _timestamp(now + timedelta(seconds=IDLE_SECONDS)),
                    row["id"],
                ),
            )
        return session

    def csrf_token(self, session: Session) -> str:
        """Keep one stable opaque token per session across HTML renders."""
        with self._csrf_lock:
            token = self._csrf_tokens.get(session.id)
            if token:
                return token
            if session.csrf_token:
                self._csrf_tokens[session.id] = session.csrf_token
                return session.csrf_token
            token = secrets.token_urlsafe(32)
            with self.workspace.store.transaction() as connection:
                changed = connection.execute(
                    "UPDATE sessions SET csrf_sha256=? WHERE id=? AND revoked_at IS NULL",
                    (_sha256(token), session.id),
                )
                if changed.rowcount != 1:
                    raise VeridirError("AUTHENTICATION_REQUIRED", "Browser authentication required")
            self._csrf_tokens[session.id] = token
            return token

    def validate_csrf(self, session: Session, token: str) -> bool:
        supplied_hash = _sha256(token)
        with self.workspace.store.connect() as connection:
            row = connection.execute(
                "SELECT csrf_sha256 FROM sessions WHERE id=? AND revoked_at IS NULL",
                (session.id,),
            ).fetchone()
        return row is not None and hmac.compare_digest(row["csrf_sha256"], supplied_hash)

    def expire_sessions(self, now: datetime | None = None) -> None:
        current = self.settings.clock() if now is None else now
        with self.workspace.store.transaction() as connection:
            connection.execute(
                "UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL AND expires_at<=?",
                (_timestamp(current), _timestamp(current)),
            )

    def revoke_session(self, raw_token: str) -> None:
        with self.workspace.store.transaction() as connection:
            connection.execute(
                "UPDATE sessions SET revoked_at=? WHERE token_sha256=? AND revoked_at IS NULL",
                (_timestamp(self.settings.clock()), _sha256(raw_token)),
            )


def client_address(request: Request) -> str:
    # Proxy headers are never trusted by this directly bound loopback application.
    return request.client.host if request.client is not None else "unknown"
