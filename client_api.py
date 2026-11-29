
import json
import secrets
import hmac
from datetime import datetime, date, timezone

from flask import request, jsonify


# =========================================================
# PRIME NET CLIENT API
# Device ID authentication
# =========================================================

def register_client_api(app, database, execute, make_config):

    # -----------------------------------------------------
    # HELPERS
    # -----------------------------------------------------

    def now():
        return datetime.now(timezone.utc).isoformat()

    def response(success, message, status=200, **extra):
        result = {
            "success": success,
            "message": message
        }
        result.update(extra)
        return jsonify(result), status

    def get_device_id(data=None):
        data = data or {}

        value = (
            request.headers.get("X-Device-Id")
            or data.get("device_id")
            or ""
        )

        value = str(value).strip()

        if not value or len(value) < 8 or len(value) > 200:
            return None

        return value

    def get_session_token():
        authorization = request.headers.get("Authorization", "")

        if authorization.lower().startswith("bearer "):
            return authorization[7:].strip()

        return request.headers.get("X-Session-Token", "").strip()

    def get_account_status(account):
        if not account:
            return "Not found"

        if account["status"] != "Active":
            return str(account["status"])

        expires = account["expires"]

        if expires:
            try:
                expiry = date.fromisoformat(str(expires)[:10])

                if expiry < date.today():
                    return "Expired"

            except ValueError:
                return "Invalid expiry"

        quota = int(account["quota_bytes"] or 0)
        used = int(account["traffic_used_bytes"] or 0)

        if quota > 0 and used >= quota:
            return "Quota reached"

        return "Active"

    def get_config(account):
        try:
            stored = json.loads(account["config_json"] or "{}")
        except (ValueError, TypeError):
            return None, None

        if not isinstance(stored, dict):
            return None, None

        # Clipboard imports store the original parsed
        # configuration inside the "parsed" field.

        if isinstance(stored.get("parsed"), dict):
            config = stored["parsed"]
        else:
            config = stored

        config = dict(config)

        link = (
            stored.get("link")
            if stored.get("mode") == "clipboard"
            else None
        )

        if not link:
            link = make_config(config)

        if not link:
            return None, None

        return config, link

    def account_payload(account):
        quota = int(account["quota_bytes"] or 0)
        used = int(account["traffic_used_bytes"] or 0)

        config, link = get_config(account)

        if not config or not link:
            return None

        return {
            "id": account["id"],
            "device_id": account["device_id"],
            "protocol": account["protocol"],
            "status": get_account_status(account),
            "expires": account["expires"],
            "device_limit": int(account["ip_limit"] or 0),
            "quota_bytes": quota,
            "traffic_used_bytes": used,
            "remaining_bytes": (
                max(0, quota - used) if quota > 0 else None
            ),
            "config": config,
            "share_link": link
        }

    # -----------------------------------------------------
    # DEVICE ID ACCOUNT LOOKUP
    # -----------------------------------------------------

    def find_account(connection, device_id):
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

    # -----------------------------------------------------
    # SESSION AUTHENTICATION
    # -----------------------------------------------------

    def authenticate_client(connection):
        device_id = get_device_id()
        token = get_session_token()

        if not device_id:
            return None, None, (
                response(False, "A valid Device ID is required.", 400)
            )

        if not token:
            return None, None, (
                response(False, "Session token is required.", 401)
            )

        session_row = execute(
            connection,
            """
            SELECT *
            FROM client_sessions
            WHERE session_token = ?
              AND device_id = ?
            LIMIT 1
            """,
            (token, device_id)
        ).fetchone()

        if not session_row:
            return None, None, (
                response(False, "Invalid or expired session.", 401)
            )

        account = find_account(connection, device_id)

        if not account or account["id"] != session_row["account_id"]:
            return None, None, (
                response(False, "Device ID is not authorized.", 403)
            )

        status = get_account_status(account)

        if status != "Active":
            return None, None, (
                response(
                    False,
                    "Account is not active: " + status,
                    403,
                    status=status
                )
            )

        execute(
            connection,
            """
            UPDATE client_sessions
            SET last_seen = ?
            WHERE id = ?
            """,
            (now(), session_row["id"])
        )

        return account, session_row, None

    # =====================================================
    # ACTIVATE / LOGIN
    # =====================================================

    @app.route(
        "/api/client/activate",
        methods=["POST"]
    )
    @app.route(
        "/api/client/login",
        methods=["POST"]
    )
    @app.route(
        "/api/device/activate",
        methods=["POST"]
    )
    def client_activate():

        data = request.get_json(silent=True) or {}

        device_id = get_device_id(data)

        if not device_id:
            return response(
                False,
                "A valid Device ID is required.",
                400
            )

        device_name = str(
            data.get("device_name", "Android Device")
        ).strip()[:120]

        try:
            with database() as connection:

                account = find_account(connection, device_id)

                if not account:
                    return response(
                        False,
                        "Device ID is not registered. Contact the administrator.",
                        404
                    )

                status = get_account_status(account)

                if status != "Active":
                    return response(
                        False,
                        "Account cannot connect: " + status,
                        403,
                        status=status
                    )

                payload = account_payload(account)

                if not payload:
                    return response(
                        False,
                        "The account configuration is invalid.",
                        500
                    )

                token = secrets.token_urlsafe(48)
                timestamp = now()

                # Remove old sessions for this account and device.
                execute(
                    connection,
                    """
                    DELETE FROM client_sessions
                    WHERE account_id = ?
                      AND device_id = ?
                    """,
                    (account["id"], device_id)
                )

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
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        account["id"],
                        token,
                        device_id,
                        timestamp,
                        timestamp
                    )
                )

                # Update the registered device record.

                existing_device = execute(
                    connection,
                    """
                    SELECT id
                    FROM client_devices
                    WHERE account_id = ?
                      AND device_id = ?
                    LIMIT 1
                    """,
                    (account["id"], device_id)
                ).fetchone()

                if existing_device:
                    execute(
                        connection,
                        """
                        UPDATE client_devices
                        SET device_name = ?,
                            last_seen = ?
                        WHERE id = ?
                        """,
                        (
                            device_name,
                            timestamp,
                            existing_device["id"]
                        )
                    )
                else:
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
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            account["id"],
                            device_id,
                            device_name,
                            timestamp,
                            timestamp
                        )
                    )

                # Update the account's device information.

                execute(
                    connection,
                    """
                    UPDATE accounts
                    SET device_name = ?
                    WHERE id = ?
                    """,
                    (device_name, account["id"])
                )

                return response(
                    True,
                    "Device activated successfully.",
                    200,
                    session_token=token,
                    account=payload
                )

        except Exception:
            app.logger.exception("Client activation failed")

            return response(
                False,
                "Unable to activate device. Try again later.",
                500
            )

    # =====================================================
    # REFRESH ACCOUNT
    # =====================================================

    @app.route(
        "/api/client/refresh",
        methods=["GET", "POST"]
    )
    def client_refresh():

        try:
            with database() as connection:

                account, session_row, error = authenticate_client(
                    connection
                )

                if error:
                    return error

                payload = account_payload(account)

                if not payload:
                    return response(
                        False,
                        "Could not load VPN configuration.",
                        500
                    )

                return response(
                    True,
                    "Account refreshed successfully.",
                    200,
                    account=payload
                )

        except Exception:
            app.logger.exception("Client refresh failed")

            return response(
                False,
                "Unable to refresh account.",
                500
            )

    # =====================================================
    # GET VPN CONFIGURATION
    # =====================================================

    @app.route(
        "/api/client/config",
        methods=["GET"]
    )
    def client_config():

        try:
            with database() as connection:

                account, session_row, error = authenticate_client(
                    connection
                )

                if error:
                    return error

                payload = account_payload(account)

                if not payload:
                    return response(
                        False,
                        "VPN configuration is unavailable.",
                        500
                    )

                return response(
                    True,
                    "Configuration loaded.",
                    200,
                    config=payload["config"],
                    share_link=payload["share_link"],
                    protocol=payload["protocol"],
                    expires=payload["expires"]
                )

        except Exception:
            app.logger.exception("Client configuration request failed")

            return response(
                False,
                "Unable to retrieve configuration.",
                500
            )

    # =====================================================
    # CHECK ACCOUNT STATUS
    # =====================================================

    @app.route(
        "/api/client/status",
        methods=["GET"]
    )
    def client_status():

        try:
            with database() as connection:

                account, session_row, error = authenticate_client(
                    connection
                )

                if error:
                    return error

                payload = account_payload(account)

                return response(
                    True,
                    "Account is active.",
                    200,
                    account=payload
                )

        except Exception:
            app.logger.exception("Client status check failed")

            return response(
                False,
                "Unable to check account status.",
                500
            )

    # =====================================================
    # RELEASE SESSION / DISCONNECT
    # =====================================================

    @app.route(
        "/api/client/release",
        methods=["POST"]
    )
    @app.route(
        "/api/client/logout",
        methods=["POST"]
    )
    def client_release():

        device_id = get_device_id()
        token = get_session_token()

        if not device_id or not token:
            return response(
                False,
                "Device ID and session token are required.",
                400
            )

        try:
            with database() as connection:

                session_row = execute(
                    connection,
                    """
                    SELECT id
                    FROM client_sessions
                    WHERE session_token = ?
                      AND device_id = ?
                    LIMIT 1
                    """,
                    (token, device_id)
                ).fetchone()

                if not session_row:
                    return response(
                        False,
                        "Session not found.",
                        404
                    )

                execute(
                    connection,
                    """
                    DELETE FROM client_sessions
                    WHERE id = ?
                    """,
                    (session_row["id"],)
                )

                return response(
                    True,
                    "Session released successfully."
                )

        except Exception:
            app.logger.exception("Client release failed")

            return response(
                False,
                "Unable to release session.",
                500
            )

    # =====================================================
    # DEVICE API HEALTH
    # =====================================================

    @app.route(
        "/api/client/health",
        methods=["GET"]
    )
    def client_api_health():
        return response(
            True,
            "PRIME NET client API is online.",
            200,
            service="PRIME NET",
            authentication="Device ID"
        )
