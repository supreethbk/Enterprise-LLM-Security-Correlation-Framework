
"""Local IAM foundation: password hashing, signed bearer tokens and RBAC.

This module is a prototype identity service. For production deployment,
use a managed OIDC provider and a hardened database service.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time

from dataclasses import dataclass
from enum import Enum
from pathlib import Path


# ==========================================
# EXCEPTIONS
# ==========================================

class IAMError(Exception):
    """Base exception for IAM operations."""


class AuthenticationError(IAMError):
    """Authentication failure with optional verified account identity."""

    def __init__(
        self,
        message: str,
        user_id: str | None = None,
    ):
        super().__init__(message)
        self.user_id = user_id


class AuthorizationError(IAMError):
    pass


class AccountDisabledError(AuthenticationError):
    """Authentication failure because an account or session is inactive."""


# ==========================================
# ROLES AND ACCOUNT STATUS
# ==========================================

class Role(str, Enum):
    EMPLOYEE = "employee"
    HR = "hr"
    FINANCE = "finance"
    SECURITY_ANALYST = "security_analyst"
    SECURITY_ADMIN = "security_admin"
    SYSTEM_ADMIN = "system_admin"


class AccountStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DISABLED = "disabled"


# ==========================================
# AUTHENTICATED USER
# ==========================================

@dataclass(frozen=True)
class Principal:
    user_id: str
    username: str
    role: Role
    token_id: str


# ==========================================
# ROLE-BASED ACCESS CONTROL
# ==========================================

ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {

    Role.EMPLOYEE: frozenset({
        "app:use",
        "data:read:self",
    }),

    Role.HR: frozenset({
        "app:use",
        "data:read:hr",
        "data:read:self",
    }),

    Role.FINANCE: frozenset({
        "app:use",
        "data:read:finance",
        "data:read:self",
    }),

    Role.SECURITY_ANALYST: frozenset({
        "app:use",
        "security:alerts:read",
        "security:incidents:read",
    }),

    Role.SECURITY_ADMIN: frozenset({
        "app:use",
        "security:alerts:read",
        "security:incidents:read",
        "accounts:suspend",
        "accounts:restore",
    }),

    Role.SYSTEM_ADMIN: frozenset({
        "app:use",
        "security:alerts:read",
        "security:incidents:read",
        "accounts:suspend",
        "accounts:restore",
        "system:configure",
        "users:manage",
    }),
}


# ==========================================
# TOKEN ENCODING HELPERS
# ==========================================

def _b64encode(raw: bytes) -> str:
    return (
        base64.urlsafe_b64encode(raw)
        .rstrip(b"=")
        .decode("ascii")
    )


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(
        value + "=" * (-len(value) % 4)
    )


# ==========================================
# IAM SERVICE
# ==========================================

class IAMService:
    """SQLite-backed prototype IAM service."""

    def __init__(
        self,
        database_path: str | Path | None = None,
        signing_secret: str | None = None,
        token_ttl_seconds: int = 900,
    ):

        self.database_path = Path(
            database_path
            or os.getenv(
                "IAM_DATABASE_PATH",
                "data/iam.sqlite3",
            )
        )

        self.database_path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        secret = (
            signing_secret
            or os.getenv("IAM_SIGNING_SECRET")
        )

        if not secret:
            # Without a configured secret, a per-process random key made
            # every backend restart (including uvicorn --reload) silently
            # invalidate all issued tokens, which surfaced as HTTP 401 on
            # authenticated endpoints. Persist a local key beside the IAM
            # database instead, mirroring the IAM event integrity key.
            secret = self._load_or_create_local_signing_secret()

        if len(secret) < 32:
            raise ValueError(
                "IAM signing secret must contain at least 32 characters"
            )

        self._secret = secret.encode("utf-8")

        self.token_ttl_seconds = token_ttl_seconds

        self._initialize()

    # ======================================
    # LOCAL SIGNING KEY
    # ======================================

    def _load_or_create_local_signing_secret(self) -> str:
        """Load or atomically create ``<database>.signing.key``.

        The key is local development key material: it must be kept out of
        version control and protected like the database itself. Configure
        IAM_SIGNING_SECRET for deployments that need externally managed keys.
        """

        key_path = Path(str(self.database_path) + ".signing.key")

        if not key_path.exists():
            generated = secrets.token_urlsafe(48)

            try:
                with key_path.open("x", encoding="ascii") as key_file:
                    key_file.write(generated)

                try:
                    key_path.chmod(0o600)
                except OSError:
                    pass

                return generated

            except FileExistsError:
                # Another process created it first; use that key.
                pass

        secret = key_path.read_text(encoding="ascii").strip()

        if len(secret) < 32:
            raise ValueError(
                f"IAM signing key file is invalid: {key_path.name}"
            )

        return secret

    # ======================================
    # DATABASE
    # ======================================

    def _connect(self) -> sqlite3.Connection:

        connection = sqlite3.connect(
            self.database_path,
            timeout=10,
        )

        connection.row_factory = sqlite3.Row

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        return connection

    def _initialize(self):

        with self._connect() as db:

            db.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    role TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at INTEGER NOT NULL
                )
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    token_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    FOREIGN KEY(user_id)
                    REFERENCES users(user_id)
                )
            """)

            db.execute("""
                CREATE TABLE IF NOT EXISTS issued_tokens (
                    token_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    FOREIGN KEY(user_id) REFERENCES users(user_id)
                )
            """)

    # ======================================
    # PASSWORD SECURITY
    # ======================================

    @staticmethod
    def _validate_password(password: str):

        if len(password) < 12:
            raise ValueError(
                "Password must contain at least 12 characters"
            )

        if len(password) > 256:
            raise ValueError("Password is too long")

    @staticmethod
    def _password_hash(
        password: str,
        salt: bytes,
    ) -> bytes:

        return hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            310_000,
        )

    # ======================================
    # CREATE USER
    # ======================================

    def create_user(
        self,
        username: str,
        password: str,
        role: Role,
        user_id: str | None = None,
    ) -> str:

        username = username.strip()

        if not username or len(username) > 128:
            raise ValueError(
                "Username must contain between 1 and 128 characters"
            )

        self._validate_password(password)

        if not isinstance(role, Role):
            role = Role(role)

        user_id = user_id or secrets.token_hex(16)

        salt = secrets.token_bytes(16)

        digest = self._password_hash(
            password,
            salt,
        )

        try:

            with self._connect() as db:

                db.execute(
                    """
                    INSERT INTO users (
                        user_id,
                        username,
                        password_salt,
                        password_hash,
                        role,
                        status,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user_id,
                        username,
                        salt,
                        digest,
                        role.value,
                        AccountStatus.ACTIVE.value,
                        int(time.time()),
                    ),
                )

        except sqlite3.IntegrityError as exc:

            raise ValueError(
                "Username or user ID already exists"
            ) from exc

        return user_id

    # ======================================
    # USER AUTHENTICATION
    # ======================================

    def authenticate(
        self,
        username: str,
        password: str,
    ) -> str:

        with self._connect() as db:

            row = db.execute(
                """
                SELECT *
                FROM users
                WHERE username = ? COLLATE NOCASE
                """,
                (username.strip(),),
            ).fetchone()

        # Unknown username:
        # Do not associate this attempt with any real account.
        if row is None:

            self._password_hash(
                password,
                b"\x00" * 16,
            )

            raise AuthenticationError(
                "Invalid username or password",
                user_id=None,
            )

        candidate = self._password_hash(
            password,
            row["password_salt"],
        )

        # Known username, incorrect password:
        # The user ID comes from the internal database row.
        if not hmac.compare_digest(
            candidate,
            row["password_hash"],
        ):

            raise AuthenticationError(
                "Invalid username or password",
                user_id=row["user_id"],
            )

        # Known account, inactive status:
        # The user ID comes from the internal database row.
        if row["status"] != AccountStatus.ACTIVE.value:

            raise AccountDisabledError(
                "Account is not active",
                user_id=row["user_id"],
            )

        now = int(time.time())

        payload = {
            "sub": row["user_id"],
            "usr": row["username"],
            "role": row["role"],
            "jti": secrets.token_urlsafe(18),
            "iat": now,
            "exp": now + self.token_ttl_seconds,
        }

        body = _b64encode(
            json.dumps(
                payload,
                separators=(",", ":"),
            ).encode("utf-8")
        )

        signature = _b64encode(
            hmac.new(
                self._secret,
                body.encode("ascii"),
                hashlib.sha256,
            ).digest()
        )

        token = f"{body}.{signature}"

        with self._connect() as db:
            db.execute(
                """
                INSERT INTO issued_tokens (
                    token_id,
                    user_id,
                    expires_at
                )
                VALUES (?, ?, ?)
                """,
                (
                    payload["jti"],
                    payload["sub"],
                    payload["exp"],
                ),
            )

        return token

    # ======================================
    # TOKEN VALIDATION
    # ======================================


    def authenticate_token(self, token: str) -> Principal:
        if not isinstance(token, str) or not token or len(token) > 8192:
            raise AuthenticationError("Invalid access token")

        try:
            parts = token.split(".")
            if len(parts) != 2:
                raise AuthenticationError("Malformed access token")

            body, supplied_signature = parts

            if not body or not supplied_signature:
                raise AuthenticationError("Malformed access token")

            expected_signature = _b64encode(
                hmac.new(
                    self._secret,
                    body.encode("ascii"),
                    hashlib.sha256,
                ).digest()
            )

            if not hmac.compare_digest(
                supplied_signature,
                expected_signature,
            ):
                raise AuthenticationError("Invalid access token")

            payload = json.loads(_b64decode(body))

            if not isinstance(payload, dict):
                raise AuthenticationError("Malformed access token")

            now = int(time.time())

            user_id = payload.get("sub")
            username = payload.get("usr")
            role_claim = payload.get("role")
            token_id = payload.get("jti")
            issued_at = payload.get("iat")
            expires_at = payload.get("exp")

            if not isinstance(user_id, str) or not user_id.strip():
                raise AuthenticationError("Invalid user ID")

            if not isinstance(username, str) or not username.strip():
                raise AuthenticationError("Invalid username")

            if not isinstance(token_id, str) or not token_id.strip():
                raise AuthenticationError("Invalid token ID")

            if not isinstance(role_claim, str) or not role_claim.strip():
                raise AuthenticationError("Invalid role")

            if (
                not isinstance(issued_at, int)
                or isinstance(issued_at, bool)
                or not isinstance(expires_at, int)
                or isinstance(expires_at, bool)
            ):
                raise AuthenticationError("Malformed token timestamps")

            if issued_at > now + 30:
                raise AuthenticationError("Token issued in the future")

            if expires_at <= now:
                raise AuthenticationError("Access token expired")

            if expires_at <= issued_at:
                raise AuthenticationError("Invalid token lifetime")

            if expires_at - issued_at > self.token_ttl_seconds:
                raise AuthenticationError("Token lifetime exceeds policy")

            role = Role(role_claim)

        except AuthenticationError:
            raise

        except (
            ValueError,
            KeyError,
            TypeError,
            UnicodeError,
            json.JSONDecodeError,
        ) as exc:
            raise AuthenticationError(
                "Malformed access token"
            ) from exc

        with self._connect() as db:
            user = db.execute(
                """
                SELECT status, role, username
                FROM users
                WHERE user_id = ?
                """,
                (user_id,),
            ).fetchone()

            revoked = db.execute(
                """
                SELECT 1
                FROM revoked_tokens
                WHERE token_id = ?
                AND user_id = ?
                """,
                (token_id, user_id),
            ).fetchone()

            issued = db.execute(
                """
                SELECT 1
                FROM issued_tokens
                WHERE token_id = ?
                AND user_id = ?
                AND expires_at = ?
                AND expires_at > ?
                """,
                (token_id, user_id, expires_at, now),
            ).fetchone()

        if (
            user is None
            or user["status"] != AccountStatus.ACTIVE.value
            or revoked is not None
            or issued is None
        ):
            raise AccountDisabledError(
                "Account or session is no longer active"
            )

        if user["username"] != username:
            raise AuthenticationError("Token identity mismatch")

        try:
            database_role = Role(user["role"])
        except ValueError as exc:
            raise AuthenticationError(
                "Invalid account role"
            ) from exc

        return Principal(
            user_id=user_id,
            username=user["username"],
            role=database_role,
            token_id=token_id,
        )

    # ======================================
    # PERMISSION CHECKING
    # ======================================

    def has_permission(
        self,
        principal: Principal,
        permission: str,
    ) -> bool:

        return permission in ROLE_PERMISSIONS[
            principal.role
        ]

    def require_permission(
        self,
        principal: Principal,
        permission: str,
    ):

        if not self.has_permission(
            principal,
            permission,
        ):

            raise AuthorizationError(
                "Permission denied"
            )

    # ======================================
    # ACCOUNT STATUS MANAGEMENT
    # ======================================

    def set_account_status(
        self,
        user_id: str,
        status: AccountStatus,
    ):

        if not isinstance(status, AccountStatus):
            status = AccountStatus(status)

        now = int(time.time())

        with self._connect() as db:

            cursor = db.execute(
                """
                UPDATE users
                SET status = ?
                WHERE user_id = ?
                """,
                (status.value, user_id),
            )

            if cursor.rowcount != 1:
                raise ValueError("User not found")

            if status != AccountStatus.ACTIVE:
                db.execute(
                    """
                    INSERT OR IGNORE INTO revoked_tokens (
                        token_id,
                        user_id,
                        expires_at
                    )
                    SELECT token_id, user_id, expires_at
                    FROM issued_tokens
                    WHERE user_id = ?
                    AND expires_at > ?
                    """,
                    (user_id, now),
                )

    # ======================================
    # TOKEN REVOCATION
    # ======================================

    def revoke_token(
        self,
        principal: Principal,
    ):

        with self._connect() as db:

            db.execute(
                """
                INSERT OR IGNORE INTO revoked_tokens (
                    token_id,
                    user_id,
                    expires_at
                )
                VALUES (?, ?, ?)
                """,
                (
                    principal.token_id,
                    principal.user_id,
                    int(time.time()) + self.token_ttl_seconds,
                ),
            )

    # ======================================
    # LIST USERS
    # ======================================

    def list_users(self) -> list[dict[str, str]]:

        with self._connect() as db:

            rows = db.execute(
                """
                SELECT user_id, username, role, status
                FROM users
                ORDER BY username
                """
            ).fetchall()

        return [
            dict(row)
            for row in rows
        ]
