
import os
import re
import hmac
import sqlite3
import hashlib
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone


DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
DATABASE_PATH = os.getenv("DATABASE_PATH", "primenet.db")
USE_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def normalize_device_id(value):
    value = str(value or "").strip().upper()
    value = re.sub(r"[^A-Z0-9-]", "", value)
    return value or None


def connect():
    if USE_POSTGRES:
        try:
            import psycopg2
            from psycopg2.extras import RealDictCursor

            conn = psycopg2.connect(DATABASE_URL)
            conn.cursor_factory = RealDictCursor
            return conn
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL requires psycopg2-binary in requirements.txt"
            ) from exc

    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


class CursorResult:
    def __init__(self, cursor, postgres=False):
        self.cursor = cursor
        self.postgres = postgres

    @property
    def lastrowid(self):
        return getattr(self.cursor, "lastrowid", None)

    @property
    def rowcount(self):
        return self.cursor.rowcount

    def fetchone(self):
        return self.cursor.fetchone()

    def fetchall(self):
        return self.cursor.fetchall()


def execute(conn, sql, params=()):
    if USE_POSTGRES:
        sql = sql.replace("?", "%s")
    cursor = conn.cursor()
    cursor.execute(sql, params)
    return CursorResult(cursor, USE_POSTGRES)


@contextmanager
def database():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def hash_password(password):
    password = str(password or "")
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        260000
    ).hex()
    return f"pbkdf2_sha256${salt}${digest}"


def verify_password(password, stored_hash):
    if not password or not stored_hash:
        return False

    try:
        algorithm, salt, expected = stored_hash.split("$", 2)
        if algorithm != "pbkdf2_sha256":
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            str(password).encode("utf-8"),
            salt.encode("utf-8"),
            260000
        ).hex()

        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _columns(conn, table):
    if USE_POSTGRES:
        rows = execute(
            conn,
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public' AND table_name = ?
            """,
            (table,)
        ).fetchall()
        return {row["column_name"] for row in rows}

    rows = execute(conn, f"PRAGMA table_info({table})").fetchall()
    return {row["name"] for row in rows}


def _add_missing_columns(conn, table, definitions):
    existing = _columns(conn, table)

    for name, definition in definitions.items():
        if name not in existing:
            execute(
                conn,
                f"ALTER TABLE {table} ADD COLUMN {name} {definition}"
            )


def _create_tables(conn):
    if USE_POSTGRES:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS admins (
                id BIGSERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password TEXT,
                password_hash TEXT,
                role TEXT DEFAULT 'admin',
                is_active INTEGER DEFAULT 1,
                session_version INTEGER DEFAULT 1,
                created TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS accounts (
                id BIGSERIAL PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT,
                protocol TEXT,
                expires TEXT,
                status TEXT DEFAULT 'active',
                created TEXT,
                password_text TEXT,
                config_json TEXT,
                creator_name TEXT,
                ip_limit INTEGER DEFAULT 1,
                ended TEXT,
                dead_reason TEXT,
                quota_bytes BIGINT DEFAULT 0,
                traffic_used_bytes BIGINT DEFAULT 0,
                device_id TEXT,
                device_activated_at TEXT,
                device_name TEXT,
                visible_name TEXT,
                creation_method TEXT,
                trial_code TEXT,
                avatar_id INTEGER,
                owner_admin_id BIGINT,
                account_limit INTEGER DEFAULT 1
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS client_sessions (
                id BIGSERIAL PRIMARY KEY,
                account_id BIGINT NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                device_id TEXT,
                created_at TEXT,
                last_seen TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS client_devices (
                id BIGSERIAL PRIMARY KEY,
                account_id BIGINT NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT,
                created_at TEXT,
                last_seen TEXT,
                UNIQUE(account_id, device_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS traffic_usage_events (
                id BIGSERIAL PRIMARY KEY,
                account_id BIGINT NOT NULL,
                bytes_used BIGINT DEFAULT 0,
                created_at TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                id BIGSERIAL PRIMARY KEY,
                account_id BIGINT NOT NULL,
                bytes_used BIGINT DEFAULT 0,
                snapshot_at TEXT
            )
            """
        ]
    else:
        statements = [
            """
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT,
                password_hash TEXT,
                role TEXT DEFAULT 'admin',
                is_active INTEGER DEFAULT 1,
                session_version INTEGER DEFAULT 1,
                created TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT,
                protocol TEXT,
                expires TEXT,
                status TEXT DEFAULT 'active',
                created TEXT,
                password_text TEXT,
                config_json TEXT,
                creator_name TEXT,
                ip_limit INTEGER DEFAULT 1,
                ended TEXT,
                dead_reason TEXT,
                quota_bytes INTEGER DEFAULT 0,
                traffic_used_bytes INTEGER DEFAULT 0,
                device_id TEXT,
                device_activated_at TEXT,
                device_name TEXT,
                visible_name TEXT,
                creation_method TEXT,
                trial_code TEXT,
                avatar_id INTEGER,
                owner_admin_id INTEGER,
                account_limit INTEGER DEFAULT 1
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS client_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id INTEGER NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                device_id TEXT,
                created_at TEXT,
                last_seen TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS client_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT,
                created_at TEXT,
                last_seen TEXT,
                UNIQUE(account_id, device_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS traffic_usage_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id INTEGER NOT NULL,
                bytes_used INTEGER DEFAULT 0,
                created_at TEXT
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id INTEGER NOT NULL,
                bytes_used INTEGER DEFAULT 0,
                snapshot_at TEXT
            )
            """
        ]

    for statement in statements:
        execute(conn, statement)


def _migrate_schema(conn):
    _add_missing_columns(conn, "admins", {
        "password": "TEXT",
        "password_hash": "TEXT",
        "role": "TEXT DEFAULT 'admin'",
        "is_active": "INTEGER DEFAULT 1",
        "session_version": "INTEGER DEFAULT 1",
        "created": "TEXT"
    })

    _add_missing_columns(conn, "accounts", {
        "password_hash": "TEXT",
        "protocol": "TEXT",
        "expires": "TEXT",
        "status": "TEXT DEFAULT 'active'",
        "created": "TEXT",
        "password_text": "TEXT",
        "config_json": "TEXT",
        "creator_name": "TEXT",
        "ip_limit": "INTEGER DEFAULT 1",
        "ended": "TEXT",
        "dead_reason": "TEXT",
        "quota_bytes": "BIGINT DEFAULT 0" if USE_POSTGRES else "INTEGER DEFAULT 0",
        "traffic_used_bytes": "BIGINT DEFAULT 0" if USE_POSTGRES else "INTEGER DEFAULT 0",
        "device_id": "TEXT",
        "device_activated_at": "TEXT",
        "device_name": "TEXT",
        "visible_name": "TEXT",
        "creation_method": "TEXT",
        "trial_code": "TEXT",
        "avatar_id": "INTEGER",
        "owner_admin_id": "BIGINT" if USE_POSTGRES else "INTEGER",
        "account_limit": "INTEGER DEFAULT 1"
    })

    _add_missing_columns(conn, "client_sessions", {
        "account_id": "BIGINT" if USE_POSTGRES else "INTEGER",
        "session_token": "TEXT",
        "device_id": "TEXT",
        "created_at": "TEXT",
        "last_seen": "TEXT"
    })

    _add_missing_columns(conn, "client_devices", {
        "account_id": "BIGINT" if USE_POSTGRES else "INTEGER",
        "device_id": "TEXT",
        "device_name": "TEXT",
        "created_at": "TEXT",
        "last_seen": "TEXT"
    })


def _create_indexes(conn):
    execute(
        conn,
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_device_id_unique
        ON accounts(device_id)
        WHERE device_id IS NOT NULL AND device_id != ''
        """
    )
    execute(
        conn,
        """
        CREATE UNIQUE INDEX IF NOT EXISTS idx_client_devices_unique
        ON client_devices(account_id, device_id)
        """
    )
    execute(
        conn,
        """
        CREATE INDEX IF NOT EXISTS idx_client_devices_device
        ON client_devices(device_id)
        """
    )
    execute(
        conn,
        """
        CREATE INDEX IF NOT EXISTS idx_client_sessions_account
        ON client_sessions(account_id)
        """
    )


def _migrate_legacy_devices(conn):
    rows = execute(
        conn,
        """
        SELECT id, device_id, device_name, device_activated_at
        FROM accounts
        WHERE device_id IS NOT NULL AND device_id != ''
        """
    ).fetchall()

    for row in rows:
        execute(
            conn,
            """
            INSERT INTO client_devices
                (account_id, device_id, device_name, created_at, last_seen)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(account_id, device_id) DO NOTHING
            """,
            (
                row["id"],
                row["device_id"],
                row["device_name"],
                row["device_activated_at"] or utc_now(),
                utc_now()
            )
        )


def init_db():
    with database() as conn:
        _create_tables(conn)
        _migrate_schema(conn)
        _create_indexes(conn)
        _migrate_legacy_devices(conn)

        owner_username = os.getenv("ADMIN_USER", "admin").strip()
        owner_password = os.getenv("ADMIN_PASS", "").strip()

        owner = execute(
            conn,
            "SELECT * FROM admins WHERE username = ?",
            (owner_username,)
        ).fetchone()

        if owner is None and owner_password:
            execute(
                conn,
                """
                INSERT INTO admins
                    (username, password_hash, role, is_active, session_version, created)
                VALUES (?, ?, 'owner', 1, 1, ?)
                """,
                (owner_username, hash_password(owner_password), utc_now())
            )
        elif owner is not None:
            # Preserve the existing password hash and existing owner account.
            execute(
                conn,
                """
                UPDATE admins
                SET role = 'owner', is_active = 1
                WHERE id = ?
                """,
                (owner["id"],)
            )


def get_admin_by_username(username):
    with database() as conn:
        return execute(
            conn,
            "SELECT * FROM admins WHERE username = ?",
            (username,)
        ).fetchone()


def create_admin(username, password, role="admin"):
    username = str(username or "").strip()
    if not username or not password:
        raise ValueError("Username and password are required.")

    with database() as conn:
        if USE_POSTGRES:
            row = execute(
                conn,
                """
                INSERT INTO admins
                    (username, password_hash, role, is_active, session_version, created)
                VALUES (?, ?, ?, 1, 1, ?)
                RETURNING id
                """,
                (username, hash_password(password), role, utc_now())
            ).fetchone()
            return row["id"]

        result = execute(
            conn,
            """
            INSERT INTO admins
                (username, password_hash, role, is_active, session_version, created)
            VALUES (?, ?, ?, 1, 1, ?)
            """,
            (username, hash_password(password), role, utc_now())
        )
        return result.lastrowid


def list_admins():
    with database() as conn:
        return execute(
            conn,
            """
            SELECT id, username, role, is_active, created
            FROM admins
            ORDER BY id
            """
        ).fetchall()


def deactivate_admin(admin_id):
    with database() as conn:
        execute(
            conn,
            """
            UPDATE admins
            SET is_active = 0,
                session_version = COALESCE(session_version, 0) + 1
            WHERE id = ? AND role != 'owner'
            """,
            (admin_id,)
        )


def reactivate_admin(admin_id):
    with database() as conn:
        execute(
            conn,
            """
            UPDATE admins
            SET is_active = 1
            WHERE id = ? AND role != 'owner'
            """,
            (admin_id,)
        )


def get_account(account_id):
    with database() as conn:
        return execute(
            conn,
            "SELECT * FROM accounts WHERE id = ?",
            (account_id,)
        ).fetchone()


def get_accounts():
    with database() as conn:
        return execute(
            conn,
            "SELECT * FROM accounts ORDER BY id DESC"
        ).fetchall()


def find_account_by_device_id(device_id):
    device_id = normalize_device_id(device_id)
    if not device_id:
        return None

    with database() as conn:
        row = execute(
            conn,
            """
            SELECT a.*
            FROM client_devices d
            JOIN accounts a ON a.id = d.account_id
            WHERE d.device_id = ?
            LIMIT 1
            """,
            (device_id,)
        ).fetchone()

        if row:
            return row

        return execute(
            conn,
            "SELECT * FROM accounts WHERE device_id = ? LIMIT 1",
            (device_id,)
        ).fetchone()


def register_account_device(account_id, device_id, device_name=None):
    device_id = normalize_device_id(device_id)
    if not device_id:
        raise ValueError("A valid Device ID is required.")

    with database() as conn:
        account = execute(
            conn,
            "SELECT * FROM accounts WHERE id = ?",
            (account_id,)
        ).fetchone()

        if not account:
            raise ValueError("Account not found.")

        if str(account["status"] or "").lower() != "active":
            raise ValueError("This account is not active.")

        existing = execute(
            conn,
            "SELECT * FROM client_devices WHERE device_id = ?",
            (device_id,)
        ).fetchone()

        if existing and int(existing["account_id"]) != int(account_id):
            raise ValueError("This Device ID is already registered to another account.")

        legacy = execute(
            conn,
            """
            SELECT id FROM accounts
            WHERE device_id = ? AND id != ?
            LIMIT 1
            """,
            (device_id, account_id)
        ).fetchone()

        if legacy:
            raise ValueError("This Device ID is already assigned to another account.")

        registered = execute(
            conn,
            """
            SELECT id FROM client_devices
            WHERE account_id = ? AND device_id = ?
            """,
            (account_id, device_id)
        ).fetchone()

        if not registered:
            count = execute(
                conn,
                "SELECT COUNT(*) AS total FROM client_devices WHERE account_id = ?",
                (account_id,)
            ).fetchone()["total"]

            limit = int(account["account_limit"] or 1)
            if int(count) >= limit:
                raise ValueError("This account has reached its device limit.")

            now = utc_now()
            execute(
                conn,
                """
                INSERT INTO client_devices
                    (account_id, device_id, device_name, created_at, last_seen)
                VALUES (?, ?, ?, ?, ?)
                """,
                (account_id, device_id, device_name, now, now)
            )
        else:
            execute(
                conn,
                """
                UPDATE client_devices
                SET device_name = COALESCE(?, device_name),
                    last_seen = ?
                WHERE account_id = ? AND device_id = ?
                """,
                (device_name, utc_now(), account_id, device_id)
            )

        execute(
            conn,
            """
            UPDATE accounts
            SET device_id = COALESCE(device_id, ?),
                device_name = COALESCE(?, device_name),
                device_activated_at = COALESCE(device_activated_at, ?)
            WHERE id = ?
            """,
            (device_id, device_name, utc_now(), account_id)
        )

        return True


def bind_account_device(account_id, device_id, device_name=None):
    return register_account_device(account_id, device_id, device_name)


def release_account_device(account_id, device_id):
    device_id = normalize_device_id(device_id)
    if not device_id:
        return False

    with database() as conn:
        execute(
            conn,
            """
            DELETE FROM client_sessions
            WHERE account_id = ? AND device_id = ?
            """,
            (account_id, device_id)
        )

        result = execute(
            conn,
            """
            DELETE FROM client_devices
            WHERE account_id = ? AND device_id = ?
            """,
            (account_id, device_id)
        )

        execute(
            conn,
            """
            UPDATE accounts
            SET device_id = NULL,
                device_name = NULL,
                device_activated_at = NULL
            WHERE id = ? AND device_id = ?
            """,
            (account_id, device_id)
        )

        return result.rowcount > 0


def list_account_devices(account_id):
    with database() as conn:
        return execute(
            conn,
            """
            SELECT *
            FROM client_devices
            WHERE account_id = ?
            ORDER BY created_at
            """,
            (account_id,)
        ).fetchall()


def create_client_session(account_id, device_id, device_name=None):
    device_id = normalize_device_id(device_id)
    if not device_id:
        raise ValueError("A valid Device ID is required.")

    register_account_device(account_id, device_id, device_name)
    token = secrets.token_urlsafe(48)
    now = utc_now()

    with database() as conn:
        execute(
            conn,
            """
            INSERT INTO client_sessions
                (account_id, session_token, device_id, created_at, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (account_id, token, device_id, now, now)
        )

    return token


def get_client_session(token):
    if not token:
        return None

    with database() as conn:
        row = execute(
            conn,
            """
            SELECT s.*, a.username, a.status, a.expires,
                   a.quota_bytes, a.traffic_used_bytes
            FROM client_sessions s
            JOIN accounts a ON a.id = s.account_id
            WHERE s.session_token = ?
            LIMIT 1
            """,
            (token,)
        ).fetchone()

        if row:
            execute(
                conn,
                "UPDATE client_sessions SET last_seen = ? WHERE id = ?",
                (utc_now(), row["id"])
            )

        return row


def revoke_client_session(token):
    if not token:
        return

    with database() as conn:
        execute(
            conn,
            "DELETE FROM client_sessions WHERE session_token = ?",
            (token,)
        )


def revoke_account_sessions(account_id):
    with database() as conn:
        execute(
            conn,
            "DELETE FROM client_sessions WHERE account_id = ?",
            (account_id,)
        )


def record_traffic_usage(account_id, bytes_used):
    amount = max(0, int(bytes_used or 0))

    with database() as conn:
        execute(
            conn,
            """
            UPDATE accounts
            SET traffic_used_bytes = COALESCE(traffic_used_bytes, 0) + ?
            WHERE id = ?
            """,
            (amount, account_id)
        )

        execute(
            conn,
            """
            INSERT INTO traffic_usage_events
                (account_id, bytes_used, created_at)
            VALUES (?, ?, ?)
            """,
            (account_id, amount, utc_now())
        )


def format_bytes(value):
    value = max(0, int(value or 0))
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(value)

    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.2f} {unit}"
        size /= 1024

    return f"{size:.2f} TB"
