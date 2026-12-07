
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
            "Install psycopg2-binary in requirements.txt"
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
    def __init__(self, cursor):
        self.cursor = cursor

    def fetchone(self):
        return self.cursor.fetchone()

    def fetchall(self):
        return self.cursor.fetchall()

    def __iter__(self):
        return iter(self.cursor)

    @property
    def rowcount(self):
        return self.cursor.rowcount

    @property
    def lastrowid(self):
        return getattr(self.cursor, "lastrowid", None)


def execute(connection, sql, params=()):
    if USE_POSTGRES:
        sql = sql.replace("?", "%s")
        cursor = connection.cursor()
        cursor.execute(sql, params)
        return CursorResult(cursor)

    return connection.execute(sql, params)


# =========================================================
# PASSWORD SECURITY
# =========================================================

PASSWORD_ITERATIONS = 200000


def password_hash(password):
    if not isinstance(password, str) or not password:
        raise ValueError("A password is required.")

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
        parts = str(stored_hash).split("$")

        if len(parts) == 4:
            algorithm, iterations, salt_hex, digest_hex = parts

            if algorithm != "pbkdf2_sha256":
                return False

        elif len(parts) == 3:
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

    if not 8 <= len(device_id) <= 200:
        raise ValueError("Invalid Device ID length.")

    if not re.fullmatch(r"[A-Z0-9._:-]+", device_id):
        raise ValueError("Device ID contains invalid characters.")

    return device_id


def find_account_by_device_id(connection, device_id):
    device_id = normalize_device_id(device_id)

    # New multi-device registration system.
    account = execute(
        connection,
        """
        SELECT a.*
        FROM client_devices d
        JOIN accounts a ON a.id = d.account_id
        WHERE d.device_id = ?
        LIMIT 1
        """,
        (device_id,)
    ).fetchone()

    if account:
        return account

    # Backwards compatibility for older single-device accounts.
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


def registered_devices(connection, account_id):
    return execute(
        connection,
        """
        SELECT
            id,
            account_id,
            device_id,
            device_name,
            created_at,
            last_seen
        FROM client_devices
        WHERE account_id = ?
        ORDER BY id ASC
        """,
        (account_id,)
    ).fetchall()


def registered_device_count(connection, account_id):
    devices = registered_devices(connection, account_id)
    registered_ids = {
        str(row["device_id"]).upper()
        for row in devices
    }

    # Count an old single-device binding if it has not
    # already been included in client_devices.
    account = execute(
        connection,
        """
        SELECT device_id
        FROM accounts
        WHERE id = ?
        LIMIT 1
        """,
        (account_id,)
    ).fetchone()

    if account and account["device_id"]:
        old_id = str(account["device_id"]).upper()
        registered_ids.add(old_id)

    return len(registered_ids)


def register_account_device(
    connection,
    account_id,
    device_id,
    device_name=""
):
    device_id = normalize_device_id(device_id)

    account = execute(
        connection,
        """
        SELECT *
        FROM accounts
        WHERE id = ?
        LIMIT 1
        """,
        (account_id,)
    ).fetchone()

    if not account:
        raise ValueError("Account not found.")

    if str(account["status"] or "").lower() not in (
        "active", "trial", "enabled"
    ):
        raise ValueError("This account is not active.")

    # Do not allow the same installation to be registered
    # against two different accounts.
    existing = execute(
        connection,
        """
        SELECT account_id
        FROM client_devices
        WHERE device_id = ?
        LIMIT 1
        """,
        (device_id,)
    ).fetchone()

    if existing and str(existing["account_id"]) != str(account_id):
        raise ValueError(
            "This Device ID is already registered to another account."
        )

    old_binding = execute(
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

    if old_binding:
        raise ValueError(
            "This Device ID is already registered to another account."
        )

    limit = account["account_limit"]

    try:
        limit = int(limit or 1)
    except (ValueError, TypeError):
        limit = 1

    if limit < 1:
        raise ValueError("The device limit is invalid.")

    already_registered = execute(
        connection,
        """
        SELECT id
        FROM client_devices
        WHERE account_id = ? AND device_id = ?
        LIMIT 1
        """,
        (account_id, device_id)
    ).fetchone()

    if not already_registered:
        current_count = registered_device_count(
            connection,
            account_id
        )

        if current_count >= limit:
            raise ValueError(
                f"Device limit reached ({current_count}/{limit})."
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
    else:
        execute(
            connection,
            """
            UPDATE client_devices
            SET device_name = ?,
                last_seen = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (device_name or "", already_registered["id"])
        )

    return True


def bind_account_device(
    connection,
    account_id,
    device_id,
    device_name=""
):
    # Keep this function for older app.py code.
    # New registrations are stored in client_devices.
    register_account_device(
        connection,
        account_id,
        device_id,
        device_name
    )

    execute(
        connection,
        """
        UPDATE accounts
        SET device_id = ?,
            device_name = ?,
            device_activated_at = CURRENT_TIMESTAMP
        WHERE id = ?
        """,
        (
            normalize_device_id(device_id),
            device_name or "",
            account_id
        )
    )


def release_account_device(connection, account_id, device_id):
    device_id = normalize_device_id(device_id)

    execute(
        connection,
        """
        DELETE FROM client_sessions
        WHERE account_id = ? AND device_id = ?
        """,
        (account_id, device_id)
    )

    execute(
        connection,
        """
        DELETE FROM client_devices
        WHERE account_id = ? AND device_id = ?
        """,
        (account_id, device_id)
    )

    # Clear an older single-device binding if it matches.
    execute(
        connection,
        """
        UPDATE accounts
        SET device_id = NULL,
            device_name = '',
            device_activated_at = NULL
        WHERE id = ? AND device_id = ?
        """,
        (account_id, device_id)
    )

    return True


# =========================================================
# ADMINISTRATOR MANAGEMENT
# =========================================================

def get_admin_by_username(connection, username):
    return execute(
        connection,
        """
        SELECT *
        FROM admins
        WHERE LOWER(username) = LOWER(?)
        LIMIT 1
        """,
        (str(username or "").strip(),)
    ).fetchone()


def get_admin_by_id(connection, admin_id):
    return execute(
        connection,
        """
        SELECT *
        FROM admins
        WHERE id = ?
        LIMIT 1
        """,
        (admin_id,)
    ).fetchone()


def create_admin(connection, username, password):
    username = str(username or "").strip()

    if len(username) < 3 or len(username) > 60:
        raise ValueError(
            "Username must contain 3 to 60 characters."
        )

    if not re.fullmatch(r"[A-Za-z0-9_.-]+", username):
        raise ValueError("Username contains invalid characters.")

    if not isinstance(password, str) or len(password) < 8:
        raise ValueError(
            "Password must contain at least 8 characters."
        )

    if get_admin_by_username(connection, username):
        raise ValueError("That username already exists.")

    hashed = password_hash(password)

    if USE_POSTGRES:
        result = execute(
            connection,
            """
            INSERT INTO admins (
                username, password, password_hash,
                role, is_active, session_version, created
            )
            VALUES (?, ?, ?, 'admin', 1, 0, CURRENT_TIMESTAMP)
            RETURNING id
            """,
            (username, hashed, hashed)
        )
        row = result.fetchone()
        return row["id"] if row else None

    result = execute(
        connection,
        """
        INSERT INTO admins (
            username, password, password_hash,
            role, is_active, session_version, created
        )
        VALUES (?, ?, ?, 'admin', 1, 0, CURRENT_TIMESTAMP)
        """,
        (username, hashed, hashed)
    )

    return result.lastrowid


def deactivate_admin(connection, admin_id, owner_id):
    if str(admin_id) == str(owner_id):
        raise ValueError("The Owner account cannot be deactivated.")

    admin = get_admin_by_id(connection, admin_id)

    if not admin:
        raise ValueError("Administrator not found.")

    if admin["role"] == "owner":
        raise ValueError("The Owner account is protected.")

    execute(
        connection,
        """
        UPDATE admins
        SET is_active = 0,
            session_version = COALESCE(session_version, 0) + 1
        WHERE id = ?
        """,
        (admin_id,)
    )


def reactivate_admin(connection, admin_id):
    admin = get_admin_by_id(connection, admin_id)

    if not admin:
        raise ValueError("Administrator not found.")

    if admin["role"] == "owner":
        raise ValueError("Owner account cannot be changed here.")

    execute(
        connection,
        """
        UPDATE admins
        SET is_active = 1,
            session_version = COALESCE(session_version, 0) + 1
        WHERE id = ?
        """,
        (admin_id,)
    )


def list_admins(connection):
    return execute(
        connection,
        """
        SELECT id, username, role, is_active, created
        FROM admins
        ORDER BY
            CASE WHEN role = 'owner' THEN 0 ELSE 1 END,
            id ASC
        """
    ).fetchall()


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

    register_account_device(
        connection,
        account_id,
        device_id,
        device_name
    )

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

    return token


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

def table_columns(connection, table_name):
    if USE_POSTGRES:
        rows = execute(
            connection,
            """
            SELECT column_name
            FROM information_schema.columns
            WHERE table_schema = current_schema()
              AND table_name = ?
            """,
            (table_name,)
        ).fetchall()

        return {row["column_name"] for row in rows}

    rows = execute(
        connection,
        f"PRAGMA table_info({table_name})"
    ).fetchall()

    return {row["name"] for row in rows}


def add_missing_columns(connection, table, definitions):
    existing = table_columns(connection, table)

    for column, definition in definitions.items():
        if column not in existing:
            execute(
                connection,
                f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
            )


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
                password TEXT NOT NULL DEFAULT '',
                password_hash TEXT,
                role TEXT DEFAULT 'admin',
                is_active INTEGER DEFAULT 1,
                session_version INTEGER DEFAULT 0,
                created TEXT
            )
            """
        )

        add_missing_columns(
            connection,
            "admins",
            {
                "username": "TEXT",
                "password": "TEXT NOT NULL DEFAULT ''",
                "password_hash": "TEXT",
                "role": "TEXT DEFAULT 'admin'",
                "is_active": "INTEGER DEFAULT 1",
                "session_version": "INTEGER DEFAULT 0",
                "created": "TEXT"
            }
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
                device_name TEXT DEFAULT '',
                account_limit INTEGER DEFAULT 1,
                owner_admin_id {integer_type},
                visible_name TEXT DEFAULT '',
                creation_method TEXT DEFAULT '',
                trial_code TEXT,
                avatar_id INTEGER DEFAULT 0
            )
            """
        )

        add_missing_columns(
            connection,
            "accounts",
            {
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
                "device_name": "TEXT DEFAULT ''",
                "account_limit": "INTEGER DEFAULT 1",
                "owner_admin_id": integer_type,
                "visible_name": "TEXT DEFAULT ''",
                "creation_method": "TEXT DEFAULT ''",
                "trial_code": "TEXT",
                "avatar_id": "INTEGER DEFAULT 0"
            }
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

        add_missing_columns(
            connection,
            "client_sessions",
            {
                "account_id": f"{integer_type}",
                "session_token": "TEXT",
                "device_id": "TEXT",
                "created_at": "TEXT",
                "last_seen": "TEXT"
            }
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

        add_missing_columns(
            connection,
            "client_devices",
            {
                "account_id": f"{integer_type}",
                "device_id": "TEXT",
                "device_name": "TEXT DEFAULT ''",
                "created_at": "TEXT",
                "last_seen": "TEXT"
            }
        )

        # -------------------------------------------------
        # TRAFFIC TABLES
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
        # OWNER ACCOUNT
        # -------------------------------------------------

        owner_username = os.getenv("ADMIN_USER", "").strip()
        owner_password = os.getenv("ADMIN_PASS", "")

        if owner_username and owner_password:
            owner = get_admin_by_username(
                connection,
                owner_username
            )

            if owner:
                current_hash = owner["password_hash"]

                if not current_hash:
                    current_hash = owner["password"]

                if not current_hash:
                    current_hash = password_hash(owner_password)

                execute(
                    connection,
                    """
                    UPDATE admins
                    SET password = ?,
                        password_hash = ?,
                        role = 'owner',
                        is_active = 1
                    WHERE id = ?
                    """,
                    (
                        current_hash,
                        current_hash,
                        owner["id"]
                    )
                )
            else:
                hashed = password_hash(owner_password)

                if USE_POSTGRES:
                    execute(
                        connection,
                        """
                        INSERT INTO admins (
                            username, password, password_hash,
                            role, is_active, session_version, created
                        )
                        VALUES (?, ?, ?, 'owner', 1, 0, CURRENT_TIMESTAMP)
                        """,
                        (owner_username, hashed, hashed)
                    )
                else:
                    execute(
                        connection,
                        """
                        INSERT INTO admins (
                            username, password, password_hash,
                            role, is_active, session_version, created
                        )
                        VALUES (?, ?, ?, 'owner', 1, 0, CURRENT_TIMESTAMP)
                        """,
                        (owner_username, hashed, hashed)
                    )

        # -------------------------------------------------
        # MIGRATE ACCOUNT OWNERSHIP
        # -------------------------------------------------

        # Existing accounts are assigned to the administrator
        # whose username matches creator_name. Unmatched records
        # remain unassigned and are not exposed to other admins.

        old_accounts = execute(
            connection,
            """
            SELECT id, creator_name
            FROM accounts
            WHERE owner_admin_id IS NULL
              AND creator_name IS NOT NULL
              AND creator_name != ''
            """
        ).fetchall()

        for row in old_accounts:
            creator = get_admin_by_username(
                connection,
                row["creator_name"]
            )

            if creator:
                execute(
                    connection,
                    """
                    UPDATE accounts
                    SET owner_admin_id = ?
                    WHERE id = ? AND owner_admin_id IS NULL
                    """,
                    (creator["id"], row["id"])
                )

        # -------------------------------------------------
        # MIGRATE OLD DEVICE BINDINGS
        # -------------------------------------------------

        old_devices = execute(
            connection,
            """
            SELECT id, device_id, device_name
            FROM accounts
            WHERE device_id IS NOT NULL
              AND device_id != ''
            """
        ).fetchall()

        for row in old_devices:
            existing = execute(
                connection,
                """
                SELECT id
                FROM client_devices
                WHERE account_id = ? AND device_id = ?
                LIMIT 1
                """,
                (row["id"], row["device_id"])
            ).fetchone()

            if not existing:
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
                    (
                        row["id"],
                        row["device_id"],
                        row["device_name"] or ""
                    )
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
            idx_accounts_owner
            ON accounts(owner_admin_id)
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
            idx_devices_account
            ON client_devices(account_id)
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


# =========================================================
# END
# =========================================================
