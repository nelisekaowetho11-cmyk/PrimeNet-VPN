import json
import secrets
from datetime import datetime, date, timezone
from functools import wraps

from flask import request, jsonify


def register_client_api(app, database, execute, make_config=None):

    # ---------------- HELPERS ----------------

    def now_string():
        return datetime.now(timezone.utc).isoformat()

    def error(message, status=400):
        return jsonify({
            "success": False,
            "message": message
        }), status

    def body():
        return request.get_json(silent=True) or {}

    def get_device_id():
        data = body()

        value = (
            request.headers.get("X-Device-Id")
            or data.get("device_id")
            or ""
        )

        value = str(value).strip().upper()

        if not 8 <= len(value) <= 200:
            return None

        allowed = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:"

        if any(char not in allowed for char in value):
            return None

        return value

    def get_token():
        authorization = request.headers.get("Authorization", "")

        if authorization.lower().startswith("bearer "):
            return authorization[7:].strip()

        return (
            request.headers.get("X-Session-Token")
            or body().get("session_token")
            or ""
        ).strip()

    def parse_expiry(value):
        if not value:
            return None

        if isinstance(value, datetime):
            parsed = value
        elif isinstance(value, date):
            parsed = datetime.combine(
                value,
                datetime.max.time()
            )
        else:
            try:
                parsed = datetime.fromisoformat(
                    str(value).replace("Z", "+00:00")
                )
            except Exception:
                try:
                    parsed = datetime.combine(
                        date.fromisoformat(str(value)),
                        datetime.max.time()
                    )
                except Exception:
                    return None

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed

    def get_status(account):
        if not account:
            return "Dead"

        if account.get("ended"):
            return "Dead"

        status = str(
            account.get("status") or "Active"
        ).strip().lower()

        if status not in ("active", "enabled"):
            return "Dead"

        expiry = parse_expiry(account.get("expires"))

        if expiry and expiry < datetime.now(timezone.utc):
            return "Expired"

        quota = int(account.get("quota_bytes") or 0)
        used = int(account.get("traffic_used_bytes") or 0)

        if quota > 0 and used >= quota:
            return "Quota reached"

        return "Active"

    def public_account(account):
        quota = int(account.get("quota_bytes") or 0)
        used = int(account.get("traffic_used_bytes") or 0)

        return {
            "id": account.get("id"),
            "protocol": account.get("protocol"),
            "status": get_status(account),
            "expires": account.get("expires"),
            "quota_bytes": quota,
            "traffic_used_bytes": used,
            "remaining_bytes": (
                max(0, quota - used) if quota else None
            ),
            "device_name": account.get("device_name") or ""
        }

    def get_config(account):
        raw = account.get("config_json")

        if not raw:
            return None

        if isinstance(raw, dict):
            stored = raw
        else:
            try:
                stored = json.loads(raw)
            except Exception:
                return {"link": str(raw)}

        if isinstance(stored, dict):
            if isinstance(stored.get("parsed"), dict):
                return stored["parsed"]

        return stored

    def find_account(device_id):
        with database() as conn:
            result = execute(
                conn,
                """
                SELECT *
                FROM accounts
                WHERE UPPER(device_id) = ?
                LIMIT 1
                """,
                (device_id,)
            )

            row = result.fetchone()

            return dict(row) if row else None

    def create_session(account, device_id, device_name):
        token = secrets.token_urlsafe(48)
        current = now_string()

        with database() as conn:

            execute(
                conn,
                """
                INSERT INTO client_sessions (
                    account_id,
                    session_token,
                    device_id,
                    created_at,
                    last_seen
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    account["id"],
                    token,
                    device_id,
                    current,
                    current
                )
            )

            existing = execute(
                conn,
                """
                SELECT id
                FROM client_devices
                WHERE account_id = ?
                  AND UPPER(device_id) = ?
                LIMIT 1
                """,
                (account["id"], device_id)
            ).fetchone()

            if existing:
                execute(
                    conn,
                    """
                    UPDATE client_devices
                    SET device_name = ?,
                        last_seen = ?
                    WHERE id = ?
                    """,
                    (
                        device_name,
                        current,
                        existing["id"]
                    )
                )
            else:
                execute(
                    conn,
                    """
                    INSERT INTO client_devices (
                        account_id,
                        device_id,
                        device_name,
                        created_at,
                        last_seen
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        account["id"],
                        device_id,
                        device_name,
                        current,
                        current
                    )
                )

            execute(
                conn,
                """
                UPDATE accounts
                SET device_name = ?
                WHERE id = ?
                """,
                (device_name, account["id"])
            )

        return token

    def authenticated(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            device_id = get_device_id()
            token = get_token()

            if not device_id:
                return error("A valid Device ID is required.", 400)

            if not token:
                return error(
                    "Session token is missing. Activate your device.",
                    401
                )

            with database() as conn:
                result = execute(
                    conn,
                    """
                    SELECT
                        s.id AS session_id,
                        s.account_id,
                        s.device_id AS session_device_id,
                        a.*
                    FROM client_sessions s
                    JOIN accounts a
                        ON a.id = s.account_id
                    WHERE s.session_token = ?
                      AND UPPER(s.device_id) = ?
                    LIMIT 1
                    """,
                    (token, device_id)
                )

                row = result.fetchone()

                if not row:
                    return error(
                        "Invalid session or Device ID mismatch.",
                        401
                    )

                account = dict(row)

                status = get_status(account)

                if status != "Active":
                    return error(
                        "Account is " + status +
                        ". Contact your administrator.",
                        403
                    )

                execute(
                    conn,
                    """
                    UPDATE client_sessions
                    SET last_seen = ?
                    WHERE id = ?
                    """,
                    (now_string(), account["session_id"])
                )

            return function(account, device_id, *args, **kwargs)

        return wrapper

    # ---------------- ACTIVATION ----------------

    @app.route("/api/client/activate", methods=["POST"])
    @app.route("/api/client/login", methods=["POST"])
    @app.route("/api/device/activate", methods=["POST"])
    def client_activate():

        device_id = get_device_id()

        if not device_id:
            return error("Please provide a valid Device ID.", 400)

        data = body()

        device_name = str(
            data.get("device_name") or ""
        ).strip()[:150]

        account = find_account(device_id)

        if not account:
            return error(
                "Device ID is not registered. Contact your administrator.",
                404
            )

        status = get_status(account)

        if status != "Active":
            return error(
                "Account is " + status + ". Contact your administrator.",
                403
            )

        config = get_config(account)

        if not config:
            return error(
                "No VPN configuration is available.",
                404
            )

        token = create_session(
            account,
            device_id,
            device_name
        )

        return jsonify({
            "success": True,
            "message": "Device activated successfully.",
            "device_id": device_id,
            "session_token": token,
            "account": public_account(account),
            "config": config
        }), 200

    # ---------------- REFRESH ----------------

    @app.route("/api/client/refresh", methods=["GET", "POST"])
    @authenticated
    def client_refresh(account, device_id):

        config = get_config(account)

        if not config:
            return error("No VPN configuration is available.", 404)

        return jsonify({
            "success": True,
            "message": "Account refreshed successfully.",
            "device_id": device_id,
            "account": public_account(account),
            "config": config
        }), 200

    # ---------------- CONFIGURATION ----------------

    @app.route("/api/client/config", methods=["GET"])
    @authenticated
    def client_config(account, device_id):

        config = get_config(account)

        if not config:
            return error("No VPN configuration is available.", 404)

        return jsonify({
            "success": True,
            "device_id": device_id,
            "protocol": account.get("protocol"),
            "config": config
        }), 200

    # ---------------- STATUS ----------------

    @app.route("/api/client/status", methods=["GET", "POST"])
    @authenticated
    def client_status(account, device_id):

        return jsonify({
            "success": True,
            "device_id": device_id,
            "account": public_account(account)
        }), 200

    # ---------------- LOGOUT ----------------

    @app.route("/api/client/release", methods=["POST"])
    @app.route("/api/client/logout", methods=["POST"])
    def client_release():

        device_id = get_device_id()
        token = get_token()

        if not device_id:
            return error("A valid Device ID is required.", 400)

        if not token:
            return error("Session token is missing.", 400)

        with database() as conn:

            result = execute(
                conn,
                """
                SELECT id
                FROM client_sessions
                WHERE session_token = ?
                  AND UPPER(device_id) = ?
                LIMIT 1
                """,
                (token, device_id)
            )

            session = result.fetchone()

            if not session:
                return error("Session not found.", 404)

            execute(
                conn,
                """
                DELETE FROM client_sessions
                WHERE id = ?
                """,
                (session["id"],)
            )

        return jsonify({
            "success": True,
            "message": "Device session released."
        }), 200

    # ---------------- HEALTH ----------------

    @app.route("/api/client/health", methods=["GET"])
    def client_health():

        return jsonify({
            "success": True,
            "service": "PRIME NET VPN Client API",
            "status": "online",
            "time": now_string()
        }), 200
