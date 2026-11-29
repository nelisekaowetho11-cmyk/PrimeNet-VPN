import os
import re
import hmac
import sqlite3
import hashlib
import secrets

from contextlib import contextmanager


# =========================================================
# DATABASE CONFIGURATION
# =========================================================

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
DATABASE_PATH = os.getenv("DATABASE_PATH", "primenet.db")

USE_POSTGRES = DATABASE_URL.startswith(
    ("postgres://", "postgresql://")
)

if USE_POSTGRES:
    DATABASE_URL = DATABASE_URL.replace(
        "postgres://", "postgresql://", 1
    )

    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL requires psycopg2-binary in requirements.txt"
        ) from exc


# =========================================================
# CONNECTION
# =========================================================

def connect():
    if USE_POSTGRES:
        return psycopg2.connect(
            DATABASE_URL,
            cursor_factory=RealDictCursor,
            connect_timeout=15
        )

    connection = sqlite3.connect(
        DATABASE_PATH,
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


# =========================================================
# SQL EXECUTION
# =========================================================

class CursorResult:
    def __init__(self, cursor, lastrowid=None):
        self.cursor = cursor
        self.lastrowid = lastrowid

    def fetchone(self):
        return self.cursor.fetchone()

    def fetchall(self):
        return self.cursor.fetchall()

    def __iter__(self):
        return iter(self.cursor)

    @property
    def rowcount(self):
        return self.cursor.rowcount


def execute(connection, sql, params=()):
    if not USE_POSTGRES:
        return connection.execute(sql, params)

    sql = sql.replace("?", "%s")

    is_account_insert = (
        sql.strip().upper().startswith("INSERT INTO ACCOUNTS")
        and "RETURNING" not in sql.upper()
    )

    if is_account_insert:
        sql = sql.rstrip().rstrip(";") + " RETURNING id"

    cursor = connection.cursor()
    cursor.execute(sql, params)

    inserted_id = None

    if is_account_insert:
        row = cursor.fetchone()

        if row:
            inserted_id = row["id"]

    return CursorResult(cursor, inserted_id)


# =========================================================
# PASSWORD SECURITY
# =========================================================

PASSWORD_ITERATIONS = 200000


def password_hash(password):
    if not isinstance(password, str):
        raise ValueError("Password must be text.")

    salt = secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_ITERATIONS
    )

    return (
        f"pbkdf2_sha256${PASSWORD_ITERATIONS}"
        f"${salt.hex()}${digest.hex()}"
    )


def verify_password(password, stored_hash):
    if not password or not stored_hash:
        return False

    try:
        parts = stored_hash.split("$")

        if len(parts) == 4:
            algorithm, iterations, salt_hex, digest_hex = parts

            if algorithm != "pbkdf2_sha256":
                return False

        elif len(parts) == 3:
            # Compatibility with an older hash format.
            algorithm, iterations, combined = parts

            if algorithm != "pbkdf2_sha256":
                return False

            salt_hex = combined[:32]
            digest_hex = combined[32:]

        else:
            return False

        iterations = int(iterations)

        if not 10000 <= iterations <= 2000000:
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

    except (ValueError, TypeError, UnicodeError):
        return False


# =========================================================
# DEVICE ID
# =========================================================

def normalize_device_id(device_id):
    if not isinstance(device_id, str):
        raise ValueError("Device ID is required.")

    device_id = device_id.strip().upper()

    if not device_id:
        raise ValueError("Device ID is required.")

    if len(device_id) < 8:
        raise ValueError("Device ID must contain at least 8 characters.")

    if len(device_id) > 200:
        raise ValueError("Device ID is too long.")

    if not re.fullmatch(r"[A-Z0-9._:-]+", device_id):
        raise ValueError("Device ID contains invalid characters.")

    return device_id


def find_account_by_device_id(connection, device_id):
    device_id = normalize_device_id(device_id)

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


def bind_account_device(
    connection,
    account_id,
    device_id,
    device_name=""
):
    device_id = normalize_device_id(device_id)

    existing = execute(
        connection,
        """
        SELECT id FROM accounts
        WHERE device_id = ? AND id != ?
        LIMIT 1
        """,
        (device_id, account_id)
    ).fetchone()

    if existing:
        raise ValueError("This Device ID is already registered.")

    execute(
        connection,
        """
        UPDATE accounts
        SET device_id = ?,
            device_name = ?,
            device_activated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (device_id, device_name or "", account_id)
    )


# =========================================================
# CLIENT SESSIONS
# =========================================================

def create_client_session(
    connection,
    account_id,
    device_id,
    device_name=""
):
    device_id = normalize_device_id(device_id)

    token = secrets.token_urlsafe(48)

    execute(
        connection,
        """
        INSERT INTO client_sessions (
            account_id,
            session_token,
            device_id,
            created_at,
            last_seen
        )
        VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
        """,
        (account_id, token, device_id)
    )

    execute(
        connection,
        """
        INSERT INTO client_devices (
            account_id,
            device_id,
            device_name,
            created_at,
            last_seen
        )
        VALUES (?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
        """,
        (account_id, device_id, device_name or "")
    )

    return token


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def init_db():

    if USE_POSTGRES:
        id_type = "BIGSERIAL PRIMARY KEY"
        integer_type = "BIGINT"
    else:
        id_type = "INTEGER PRIMARY KEY AUTOINCREMENT"
        integer_type = "INTEGER"

    with database() as connection:

        # -------------------------------------------------
        # ADMINS
        # -------------------------------------------------

        execute(
            connection,
            f"""
            CREATE TABLE IF NOT EXISTS admins (
                id {id_type},
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created TEXT
            )
            """
        )

        # -------------------------------------------------
        # ACCOUNTS
        # -------------------------------------------------

        execute(
            connection,
            f"""
            CREATE TABLE IF NOT EXISTS accounts (
                id {id_type},
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                protocol TEXT NOT NULL,
                expires TEXT,
                status TEXT DEFAULT 'Active',
                created TEXT,
                password_text TEXT DEFAULT '',
                config_json TEXT DEFAULT '{{}}',
                creator_name TEXT DEFAULT '',
                ip_limit INTEGER DEFAULT 0,
                ended TEXT,
                dead_reason TEXT,
                quota_bytes {integer_type} DEFAULT 0,
                traffic_used_bytes {integer_type} DEFAULT 0,
                device_id TEXT,
                device_activated_at TEXT,
                device_name TEXT DEFAULT ''
            )
            """
        )

        # -------------------------------------------------
        # MIGRATE EXISTING ACCOUNTS
        # -------------------------------------------------

        account_columns = {
            "username": "TEXT",
            "password_hash": "TEXT",
            "protocol": "TEXT DEFAULT 'VLESS'",
            "expires": "TEXT",
            "status": "TEXT DEFAULT 'Active'",
            "created": "TEXT",
            "password_text": "TEXT DEFAULT ''",
            "config_json": "TEXT DEFAULT '{}'",
            "creator_name": "TEXT DEFAULT ''",
            "ip_limit": "INTEGER DEFAULT 0",
            "ended": "TEXT",
            "dead_reason": "TEXT",
            "quota_bytes": f"{integer_type} DEFAULT 0",
            "traffic_used_bytes": f"{integer_type} DEFAULT 0",
            "device_id": "TEXT",
            "device_activated_at": "TEXT",
            "device_name": "TEXT DEFAULT ''"
        }

        if USE_POSTGRES:
            rows = execute(
                connection,
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_name = 'accounts'
                """
            ).fetchall()

            existing_columns = {
                row["column_name"] for row in rows
            }

        else:
            rows = execute(
                connection,
                "PRAGMA table_info(accounts)"
            ).fetchall()

            existing_columns = {
                row["name"] for row in rows
            }

        for column, definition in account_columns.items():
            if column not in existing_columns:
                execute(
                    connection,
                    f"ALTER TABLE accounts ADD COLUMN {column} {definition}"
                )

        # -------------------------------------------------
        # CLIENT SESSIONS
        # -------------------------------------------------

        execute(
            connection,
            f"""
            CREATE TABLE IF NOT EXISTS client_sessions (
                id {id_type},
                account_id {integer_type} NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                device_id TEXT NOT NULL,
                created_at TEXT,
                last_seen TEXT
            )
            """
        )

        # -------------------------------------------------
        # CLIENT DEVICES
        # -------------------------------------------------

        execute(
            connection,
            f"""
            CREATE TABLE IF NOT EXISTS client_devices (
                id {id_type},
                account_id {integer_type} NOT NULL,
                device_id TEXT NOT NULL,
                device_name TEXT DEFAULT '',
                created_at TEXT,
                last_seen TEXT,
                UNIQUE(account_id, device_id)
            )
            """
        )

        # -------------------------------------------------
        # TRAFFIC EVENTS
        # -------------------------------------------------

        execute(
            connection,
            f"""
            CREATE TABLE IF NOT EXISTS traffic_usage_events (
                id {id_type},
                account_id {integer_type} NOT NULL,
                bytes_used {integer_type} DEFAULT 0,
                source TEXT DEFAULT '',
                created_at TEXT
            )
            """
        )

        # -------------------------------------------------
        # TRAFFIC SNAPSHOTS
        # -------------------------------------------------

        execute(
            connection,
            f"""
            CREATE TABLE IF NOT EXISTS traffic_usage_snapshots (
                id {id_type},
                account_id {integer_type} NOT NULL,
                traffic_used_bytes {integer_type} DEFAULT 0,
                snapshot_at TEXT
            )
            """
        )

        # -------------------------------------------------
        # INDEXES
        # -------------------------------------------------

        execute(
            connection,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS
            idx_accounts_device_id
            ON accounts(device_id)
            WHERE device_id IS NOT NULL AND device_id != ''
            """
        )

        execute(
            connection,
            """
            CREATE INDEX IF NOT EXISTS
            idx_sessions_account
            ON client_sessions(account_id)
            """
        )

        execute(
            connection,
            """
            CREATE INDEX IF NOT EXISTS
            idx_sessions_device
            ON client_sessions(device_id)
            """
        )

        execute(
            connection,
            """
            CREATE INDEX IF NOT EXISTS
            idx_devices_device
            ON client_devices(device_id)
            """
        )

        execute(
            connection,
            """
            CREATE INDEX IF NOT EXISTS
            idx_traffic_events_account
            ON traffic_usage_events(account_id)
            """
        )

        execute(
            connection,
            """
            CREATE INDEX IF NOT EXISTS
            idx_traffic_events_date
            ON traffic_usage_events(created_at)
            """
        )

        # -------------------------------------------------
        # CREATE ADMIN ONLY IF ENVIRONMENT CREDENTIALS EXIST
        # -------------------------------------------------

        admin_count = execute(
            connection,
            "SELECT COUNT(*) AS n FROM admins"
        ).fetchone()["n"]

        admin_username = os.getenv("ADMIN_USER", "").strip()
        admin_password = os.getenv("ADMIN_PASS", "")

        if not admin_count and admin_username and admin_password:
            execute(
                connection,
                """
                INSERT INTO admins (
                    username,
                    password_hash,
                    created
                )
                VALUES (?, ?, CURRENT_TIMESTAMP)
                """,
                (
                    admin_username,
                    password_hash(admin_password)
                )
            )


# =========================================================
# END
# =========================================================
