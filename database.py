
import os
import sqlite3
import secrets
import hashlib
import hmac
from contextlib import contextmanager
from datetime import datetime, timezone

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
IS_POSTGRES = DATABASE_URL.startswith(("postgres://", "postgresql://"))

DB_PATH = os.getenv("DATABASE_PATH", "primenet.db")


def connect():
    if IS_POSTGRES:
        import psycopg
        from psycopg.rows import dict_row

        return psycopg.connect(
            DATABASE_URL,
            row_factory=dict_row,
            connect_timeout=15
        )

    connection = sqlite3.connect(
        DB_PATH,
        timeout=30
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


@contextmanager
def database():
    connection = connect()

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def execute(connection, sql, params=()):
    if IS_POSTGRES:
        sql = sql.replace("?", "%s")

    return connection.execute(sql, params)


def password_hash(password):
    if not isinstance(password, str) or not password:
        raise ValueError("Password cannot be empty.")

    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    )

    return "pbkdf2_sha256$200000${}${}".format(
        salt.hex(),
        digest.hex()
    )


def verify_password(password, stored):
    if not password or not stored:
        return False

    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")

        if algorithm != "pbkdf2_sha256":
            return False

        iterations = int(iterations)

        if iterations < 100000 or iterations > 2000000:
            return False

        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, AttributeError):
        return False


def _columns(connection, table):
    if IS_POSTGRES:
        rows = execute(
            connection,
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name = ?
            """,
            (table,)
        ).fetchall()

        return {row["column_name"] for row in rows}

    rows = execute(
        connection,
        "PRAGMA table_info({})".format(table)
    ).fetchall()

    return {row["name"] for row in rows}


def _add_column(connection, table, column, definition):
    if column not in _columns(connection, table):
        execute(
            connection,
            "ALTER TABLE {} ADD COLUMN {} {}".format(
                table,
                column,
                definition
            )
        )


def _create_accounts_table(connection):
    if IS_POSTGRES:
        execute(connection, """
            CREATE TABLE IF NOT EXISTS accounts (
                id BIGSERIAL PRIMARY KEY,
                username TEXT UNIQUE,
                password_hash TEXT,
                protocol TEXT NOT NULL DEFAULT 'VLESS',
                expires TEXT,
                status TEXT NOT NULL DEFAULT 'Active',
                created TEXT,
                password_text TEXT,
                config_json TEXT,
                creator_name TEXT,
                ip_limit INTEGER NOT NULL DEFAULT 0,
                ended TEXT,
                dead_reason TEXT,
                quota_bytes BIGINT NOT NULL DEFAULT 0,
                traffic_used_bytes BIGINT NOT NULL DEFAULT 0,
                device_id TEXT UNIQUE,
                device_activated_at TEXT,
                device_name TEXT
            )
        """)
    else:
        execute(connection, """
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE,
                password_hash TEXT,
                protocol TEXT NOT NULL DEFAULT 'VLESS',
                expires TEXT,
                status TEXT NOT NULL DEFAULT 'Active',
                created TEXT,
                password_text TEXT,
                config_json TEXT,
                creator_name TEXT,
                ip_limit INTEGER NOT NULL DEFAULT 0,
                ended TEXT,
                dead_reason TEXT,
                quota_bytes INTEGER NOT NULL DEFAULT 0,
                traffic_used_bytes INTEGER NOT NULL DEFAULT 0,
                device_id TEXT UNIQUE,
                device_activated_at TEXT,
                device_name TEXT
            )
        """)


def init_db():
    with database() as connection:

        # -------------------------------------------------
        # ADMINISTRATORS
        # -------------------------------------------------

        if IS_POSTGRES:
            execute(connection, """
                CREATE TABLE IF NOT EXISTS admins (
                    id BIGSERIAL PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created TEXT
                )
            """)
        else:
            execute(connection, """
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created TEXT
                )
            """)

        # -------------------------------------------------
        # ACCOUNTS
        # -------------------------------------------------

        _create_accounts_table(connection)

        # Add new fields to existing databases without
        # deleting or rebuilding existing account records.

        account_columns = {
            "username": "TEXT",
            "password_hash": "TEXT",
            "protocol": "TEXT NOT NULL DEFAULT 'VLESS'",
            "expires": "TEXT",
            "status": "TEXT NOT NULL DEFAULT 'Active'",
            "created": "TEXT",
            "password_text": "TEXT",
            "config_json": "TEXT",
            "creator_name": "TEXT",
            "ip_limit": "INTEGER NOT NULL DEFAULT 0",
            "ended": "TEXT",
            "dead_reason": "TEXT",
            "quota_bytes": "BIGINT NOT NULL DEFAULT 0",
            "traffic_used_bytes": "BIGINT NOT NULL DEFAULT 0",
            "device_id": "TEXT",
            "device_activated_at": "TEXT",
            "device_name": "TEXT"
        }

        for column, definition in account_columns.items():
            _add_column(
                connection,
                "accounts",
                column,
                definition
            )

        # -------------------------------------------------
        # TRAFFIC EVENTS
        # -------------------------------------------------

        if IS_POSTGRES:
            execute(connection, """
                CREATE TABLE IF NOT EXISTS traffic_usage_events (
                    id BIGSERIAL PRIMARY KEY,
                    account_id BIGINT NOT NULL,
                    bytes_used BIGINT NOT NULL DEFAULT 0,
                    source TEXT,
                    created_at TEXT,
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

            execute(connection, """
                CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                    id BIGSERIAL PRIMARY KEY,
                    account_id BIGINT NOT NULL,
                    traffic_used_bytes BIGINT NOT NULL DEFAULT 0,
                    snapshot_at TEXT,
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

            execute(connection, """
                CREATE TABLE IF NOT EXISTS client_sessions (
                    id BIGSERIAL PRIMARY KEY,
                    account_id BIGINT NOT NULL,
                    session_token TEXT UNIQUE NOT NULL,
                    device_id TEXT,
                    created_at TEXT,
                    last_seen TEXT,
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

            execute(connection, """
                CREATE TABLE IF NOT EXISTS client_devices (
                    id BIGSERIAL PRIMARY KEY,
                    account_id BIGINT NOT NULL,
                    device_id TEXT NOT NULL,
                    device_name TEXT,
                    created_at TEXT,
                    last_seen TEXT,
                    UNIQUE(account_id, device_id),
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

        else:
            execute(connection, """
                CREATE TABLE IF NOT EXISTS traffic_usage_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id INTEGER NOT NULL,
                    bytes_used INTEGER NOT NULL DEFAULT 0,
                    source TEXT,
                    created_at TEXT,
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

            execute(connection, """
                CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id INTEGER NOT NULL,
                    traffic_used_bytes INTEGER NOT NULL DEFAULT 0,
                    snapshot_at TEXT,
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

            execute(connection, """
                CREATE TABLE IF NOT EXISTS client_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id INTEGER NOT NULL,
                    session_token TEXT UNIQUE NOT NULL,
                    device_id TEXT,
                    created_at TEXT,
                    last_seen TEXT,
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

            execute(connection, """
                CREATE TABLE IF NOT EXISTS client_devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id INTEGER NOT NULL,
                    device_id TEXT NOT NULL,
                    device_name TEXT,
                    created_at TEXT,
                    last_seen TEXT,
                    UNIQUE(account_id, device_id),
                    FOREIGN KEY(account_id)
                        REFERENCES accounts(id)
                        ON DELETE CASCADE
                )
            """)

        # -------------------------------------------------
        # INDEXES
        # -------------------------------------------------

        execute(connection, """
            CREATE INDEX IF NOT EXISTS idx_accounts_device_id
            ON accounts(device_id)
        """)

        execute(connection, """
            CREATE INDEX IF NOT EXISTS idx_accounts_status
            ON accounts(status)
        """)

        execute(connection, """
            CREATE INDEX IF NOT EXISTS idx_traffic_account
            ON traffic_usage_events(account_id)
        """)

        execute(connection, """
            CREATE INDEX IF NOT EXISTS idx_sessions_account
            ON client_sessions(account_id)
        """)

        # -------------------------------------------------
        # DEFAULT ADMIN
        # Existing administrator credentials are preserved.
        # -------------------------------------------------

        admin_user = os.getenv("ADMIN_USER", "admin")
        admin_pass = os.getenv("ADMIN_PASS", "")

        existing_admin = execute(
            connection,
            "SELECT id FROM admins WHERE username = ?",
            (admin_user,)
        ).fetchone()

        if not existing_admin and admin_pass:
            execute(
                connection,
                """
                INSERT INTO admins (username, password_hash, created)
                VALUES (?, ?, ?)
                """,
                (
                    admin_user,
                    password_hash(admin_pass),
                    datetime.now(timezone.utc).isoformat()
                )
            )


def normalize_device_id(device_id):
    if not isinstance(device_id, str):
        raise ValueError("Device ID must be text.")

    device_id = device_id.strip()

    if not device_id:
        raise ValueError("Device ID is required.")

    if len(device_id) < 8 or len(device_id) > 200:
        raise ValueError("Invalid Device ID length.")

    return device_id


def find_account_by_device_id(device_id):
    device_id = normalize_device_id(device_id)

    with database() as connection:
        return execute(
            connection,
            """
            SELECT *
            FROM accounts
            WHERE device_id = ?
            LIMIT 1
            """,
            (device_id,)
        ).fetchone()


def bind_account_device(account_id, device_id, device_name=""):
    device_id = normalize_device_id(device_id)

    with database() as connection:
        existing = execute(
            connection,
            """
            SELECT id
            FROM accounts
            WHERE device_id = ?
              AND id != ?
            LIMIT 1
            """,
            (device_id, account_id)
        ).fetchone()

        if existing:
            raise ValueError("This Device ID is already registered.")

        account = execute(
            connection,
            "SELECT id FROM accounts WHERE id = ?",
            (account_id,)
        ).fetchone()

        if not account:
            raise ValueError("Account not found.")

        now = datetime.now(timezone.utc).isoformat()

        execute(
            connection,
            """
            UPDATE accounts
            SET device_id = ?,
                device_name = ?,
                device_activated_at = ?
            WHERE id = ?
            """,
            (
                device_id,
                str(device_name or "")[:120],
                now,
                account_id
            )
        )


def create_client_session(account_id, device_id):
    device_id = normalize_device_id(device_id)

    token = secrets.token_urlsafe(48)
    now = datetime.now(timezone.utc).isoformat()

    with database() as connection:
        account = execute(
            connection,
            """
            SELECT id
            FROM accounts
            WHERE id = ? AND device_id = ?
            """,
            (account_id, device_id)
        ).fetchone()

        if not account:
            raise ValueError("Device ID does not match this account.")

        execute(
            connection,
            """
            INSERT INTO client_sessions
            (account_id, session_token, device_id, created_at, last_seen)
            VALUES (?, ?, ?, ?, ?)
            """,
            (account_id, token, device_id, now, now)
        )

    return token
