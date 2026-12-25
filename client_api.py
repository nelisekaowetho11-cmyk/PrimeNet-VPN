
import json
import secrets
from datetime import date, datetime, timezone

from flask import Blueprint, request, jsonify


def register_client_api(
    app,
    database,
    execute,
    verify_password,
    make_config,
    decode_config,
    build_outbound=None
):
    bp = Blueprint("client_api", __name__)

    def now():
        return datetime.now(timezone.utc).isoformat()

    def error(message, status=400, code=None, **extra):
        result = {"error": message, "success": False}
        if code:
            result["code"] = code
        result.update(extra)
        return jsonify(result), status

    def normalize_device_id(value):
        value = str(value or "").strip().upper()
        value = "".join(
            character for character in value
            if character.isalnum() or character == "-"
        )
        return value or None

    def device_headers():
        device_id = normalize_device_id(
            request.headers.get("X-Device-Id")
        )
        return {
            "device_id": device_id,
            "name": (
                request.headers.get("X-Device-Name")
                or "Android device"
            ).strip()[:120],
            "platform": (
                request.headers.get("X-Device-Platform")
                or "Android"
            ).strip()[:80],
            "ip": request.headers.get(
                "X-Forwarded-For", ""
            ).split(",")[0].strip()
            or request.remote_addr
            or "unknown"
        }

    def account_by_id(conn, account_id):
        return execute(
            conn,
            "SELECT * FROM accounts WHERE id = ? LIMIT 1",
            (account_id,)
        ).fetchone()

    def expire_if_needed(conn, row):
        if not row:
            return None

        expires = row["expires"]

        if expires:
            try:
                expiry_date = date.fromisoformat(str(expires)[:10])
                if expiry_date < date.today():
                    execute(
                        conn,
                        "UPDATE accounts SET status = 'expired' WHERE id = ?",
                        (row["id"],)
                    )
                    execute(
                        conn,
                        "DELETE FROM client_sessions WHERE account_id = ?",
                        (row["id"],)
                    )
                    row = account_by_id(conn, row["id"])
            except (ValueError, TypeError):
                pass

        return row

    def account_status(row):
        if not row:
            return "not_found"

        status = str(row["status"] or "").strip().lower()

        if status not in ("active", "enabled"):
            return status or "inactive"

        expires = row["expires"]

        if expires:
            try:
                if date.fromisoformat(str(expires)[:10]) < date.today():
                    return "expired"
            except (ValueError, TypeError):
                pass

        quota = int(row["quota_bytes"] or 0)
        used = int(row["traffic_used_bytes"] or 0)

        if quota > 0 and used >= quota:
            return "quota_reached"

        return "active"

    def device_list(conn, account_id):
        rows = execute(
            conn,
            """
            SELECT device_id, name, device_name, created_at, last_seen
            FROM client_devices
            WHERE account_id = ?
            ORDER BY created_at
            """,
            (account_id,)
        ).fetchall()

        return [{
            "device_id": row["device_id"],
            "name": row["device_name"] or row["name"] or "Android device",
            "created_at": row["created_at"],
            "last_seen": row["last_seen"]
        } for row in rows]

    def device_count(conn, account_id):
        row = execute(
            conn,
            """
            SELECT COUNT(*) AS total
            FROM client_devices
            WHERE account_id = ?
            """,
            (account_id,)
        ).fetchone()
        return int(row["total"] or 0)

    def register_device(conn, account, device):
        device_id = normalize_device_id(device.get("device_id"))

        if not device_id:
            raise ValueError("A valid Device ID is required.")

        account_id = account["id"]

        existing = execute(
            conn,
            """
            SELECT account_id FROM client_devices
            WHERE device_id = ? LIMIT 1
            """,
            (device_id,)
        ).fetchone()

        if existing and int(existing["account_id"]) != int(account_id):
            raise ValueError(
                "This Device ID is already registered to another account."
            )

        legacy = execute(
            conn,
            """
            SELECT id FROM accounts
            WHERE device_id = ? AND id != ? LIMIT 1
            """,
            (device_id, account_id)
        ).fetchone()

        if legacy:
            raise ValueError(
                "This Device ID is already registered to another account."
            )

        registered = execute(
            conn,
            """
            SELECT id FROM client_devices
            WHERE account_id = ? AND device_id = ? LIMIT 1
            """,
            (account_id, device_id)
        ).fetchone()

        timestamp = now()
        device_name = device.get("name") or "Android device"

        if not registered:
            count = device_count(conn, account_id)
            limit = max(1, int(account["account_limit"] or 1))

            if count >= limit:
                raise ValueError("Device limit reached.")

            execute(
                conn,
                """
                INSERT INTO client_devices
                (
                    account_id, device_id, name, device_name,
                    created_at, last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    account_id, device_id, device_name,
                    device_name, timestamp, timestamp
                )
            )
        else:
            execute(
                conn,
                """
                UPDATE client_devices
                SET name = ?, device_name = ?, last_seen = ?
                WHERE account_id = ? AND device_id = ?
                """,
                (
                    device_name, device_name, timestamp,
                    account_id, device_id
                )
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
            (device_id, device_name, timestamp, account_id)
        )

    def profile_data(conn, row):
        quota = int(row["quota_bytes"] or 0)
        used = int(row["traffic_used_bytes"] or 0)
        left = max(0, quota - used) if quota > 0 else 0
        unlimited = quota <= 0
        status = account_status(row)

        expires = row["expires"]
        days_left = None

        if expires:
            try:
                days_left = (
                    date.fromisoformat(str(expires)[:10]) - date.today()
                ).days
            except (ValueError, TypeError):
                pass

        devices = device_list(conn, row["id"])

        return {
            "id": row["id"],
            "name": row["visible_name"] or row["username"],
            "visible_name": row["visible_name"] or row["username"],
            "username": row["username"],
            "status": status,
            "can_connect": status == "active",
            "unlimited": unlimited,
            "traffic_limit_gb": round(quota / (1024 ** 3), 3),
            "traffic_used_gb": round(used / (1024 ** 3), 3),
            "traffic_left_gb": (
                None if unlimited else round(left / (1024 ** 3), 3)
            ),
            "traffic_pct": (
                0 if unlimited else min(100, round(used / quota * 100, 2))
            ),
            "quota_bytes": quota,
            "traffic_used_bytes": used,
            "traffic_left_bytes": None if unlimited else left,
            "expires": expires,
            "days_left": days_left,
            "ip_limit": int(row["ip_limit"] or 1),
            "account_limit": int(row["account_limit"] or 1),
            "devices_in_use": len(devices),
            "devices": devices,
            "speed_limit_kbps": 0,
            "note": row["custom_message"] or "",
            "custom_message": row["custom_message"] or "",
            "sub_url": "",
            "owner": row["creator_name"] or ""
        }

    # ---------------------------------------------------------
    # VPN CONFIGURATION
    # ---------------------------------------------------------

    def normalize_saved_config(saved):
        if isinstance(saved, str):
            value = saved.strip()

            if value.startswith((
                "vless://", "vmess://", "trojan://", "ss://"
            )):
                parsed = decode_config(value)
                if not isinstance(parsed, dict):
                    raise ValueError("Could not decode the VPN link.")
                return parsed, value

            try:
                saved = json.loads(value)
            except (ValueError, TypeError):
                raise ValueError("Saved VPN configuration is invalid.")

        if isinstance(saved, list):
            if not saved:
                raise ValueError("Saved VPN configuration is empty.")
            saved = saved[0]

        if not isinstance(saved, dict):
            raise ValueError("Saved VPN configuration must be an object.")

        if isinstance(saved.get("config"), dict):
            saved = saved["config"]

        saved_link = saved.get("link") or saved.get("url")

        if (
            isinstance(saved_link, str)
            and saved_link.strip().startswith((
                "vless://", "vmess://", "trojan://", "ss://"
            ))
        ):
            parsed = decode_config(saved_link.strip())
            if not isinstance(parsed, dict):
                raise ValueError("Could not decode the saved VPN link.")
            parsed = {**parsed, **saved}
            return parsed, saved_link.strip()

        normalized = make_config(saved)

        if isinstance(normalized, str):
            value = normalized.strip()

            if value.startswith((
                "vless://", "vmess://", "trojan://", "ss://"
            )):
                parsed = decode_config(value)
                if not isinstance(parsed, dict):
                    raise ValueError("Could not decode normalized VPN link.")
                parsed = {**parsed, **saved}
                return parsed, value

            raise ValueError("Configuration normalization failed.")

        if not isinstance(normalized, dict):
            raise ValueError("Configuration normalization failed.")

        parsed = {**saved, **normalized}

        for field in (
            "proxy_address", "payload", "credential_field",
            "proxy", "proxy_port", "mux"
        ):
            if field in saved:
                parsed[field] = saved[field]

        return parsed, None

    def server_data(row):
        raw_config = row["config_json"]

        if not raw_config:
            app.logger.warning(
                "Account %s has no saved VPN configuration.", row["id"]
            )
            return []

        try:
            saved = (
                json.loads(raw_config)
                if isinstance(raw_config, str)
                else raw_config
            )

            parsed, link = normalize_saved_config(saved)

            protocol = str(
                parsed.get("protocol") or row["protocol"] or "unknown"
            ).upper()

            if protocol not in (
                "VLESS", "VMESS", "TROJAN", "SHADOWSOCKS"
            ):
                raise ValueError("Unsupported VPN protocol: " + protocol)

            server_address = (
                parsed.get("server")
                or parsed.get("address")
                or parsed.get("add")
                or ""
            )
            server_port = parsed.get("port")

            if not server_address or not server_port:
                raise ValueError(
                    "VPN configuration is missing its server address or port."
                )

            if not build_outbound:
                raise ValueError(
                    "The VPN outbound builder is not configured."
                )

            outbound = build_outbound(parsed, int(row["id"]))

            if not isinstance(outbound, dict) or not outbound:
                raise ValueError(
                    "The VPN outbound builder returned an invalid configuration."
                )

            return [{
                "id": row["id"],
                "uid": row["id"],
                "source_id": row["id"],
                "tag": "prime-server-" + str(row["id"]),
                "name": "Prime Server",
                "protocol": protocol,
                "transport": parsed.get("transport", "tcp"),
                "network": parsed.get(
                    "network", parsed.get("transport", "tcp")
                ),
                "security": parsed.get("security", ""),
                "address": server_address,
                "port": server_port,
                "link": link or "",
                "outbound": outbound
            }]

        except Exception:
            app.logger.exception(
                "Could not load account VPN configuration for account %s.",
                row["id"]
            )
            return []

    def session_payload(conn, row):
        row = expire_if_needed(conn, row)
        status = account_status(row)

        return {
            "success": True,
            "profile": profile_data(conn, row),
            "servers": server_data(row) if status == "active" else [],
            "brand": "PrimeNet VPN",
            "blocked_reason": None if status == "active" else status,
            "you": {
                "id": row["id"],
                "name": row["visible_name"] or row["username"]
            }
        }

    # ---------------------------------------------------------
    # SESSIONS AND AUTHENTICATION
    # ---------------------------------------------------------

    def create_session(conn, account, device):
        token = secrets.token_urlsafe(48)
        timestamp = now()

        execute(
            conn,
            """
            INSERT INTO client_sessions
            (
                account_id, session_token, device_id, created_at, last_seen
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                account["id"], token, device["device_id"],
                timestamp, timestamp
            )
        )

        return token

    def bearer_token():
        header = request.headers.get("Authorization", "").strip()
        if header.lower().startswith("bearer "):
            return header[7:].strip()
        return None

    def authenticated(conn):
        token = bearer_token()
        if not token:
            return None, None

        session = execute(
            conn,
            """
            SELECT * FROM client_sessions
            WHERE session_token = ? LIMIT 1
            """,
            (token,)
        ).fetchone()

        if not session:
            return None, None

        row = account_by_id(conn, session["account_id"])

        if not row:
            execute(
                conn,
                "DELETE FROM client_sessions WHERE id = ?",
                (session["id"],)
            )
            return None, None

        row = expire_if_needed(conn, row)

        if account_status(row) != "active":
            execute(
                conn,
                "DELETE FROM client_sessions WHERE id = ?",
                (session["id"],)
            )
            return None, None

        device = device_headers()
        session_device = normalize_device_id(session["device_id"])

        if not device["device_id"] or device["device_id"] != session_device:
            return None, None

        execute(
            conn,
            "UPDATE client_sessions SET last_seen = ? WHERE id = ?",
            (now(), session["id"])
        )

        try:
            register_device(conn, row, device)
        except ValueError:
            return None, None

        return row, token

    # ---------------------------------------------------------
    # PUBLIC ROUTES
    # ---------------------------------------------------------

    @bp.route("/api/client/ping", methods=["GET"])
    def client_ping():
        return jsonify({
            "success": True,
            "service": "PrimeNet VPN Client API",
            "status": "online"
        })

    @bp.route("/api/client/trial/activate", methods=["POST"])
    def activate_trial():
        data = request.get_json(silent=True) or {}

        trial_code = str(
            data.get("trial_code") or data.get("code") or ""
        ).strip().upper()

        device_id = normalize_device_id(
            data.get("device_id") or request.headers.get("X-Device-Id")
        )

        device_name = str(
            data.get("device_name")
            or request.headers.get("X-Device-Name")
            or "Android device"
        ).strip()[:120]

        if not trial_code:
            return error("Enter your trial code.")
        if not device_id:
            return error("Device ID is required.")

        device = {
            "device_id": device_id,
            "name": device_name,
            "platform": request.headers.get(
                "X-Device-Platform", "Android"
            ),
            "ip": request.remote_addr or "unknown"
        }

        try:
            with database() as conn:
                row = execute(
                    conn,
                    """
                    SELECT * FROM accounts
                    WHERE UPPER(TRIM(trial_code)) = ? LIMIT 1
                    """,
                    (trial_code,)
                ).fetchone()

                if not row:
                    return error("Invalid trial code.", 404, "invalid_trial_code")

                row = expire_if_needed(conn, row)
                status = account_status(row)

                if status != "active":
                    return error(
                        "This account cannot be activated: " + status,
                        403,
                        status
                    )

                try:
                    register_device(conn, row, device)
                except ValueError as exc:
                    return error(str(exc), 403, "device_registration_failed")

                token = create_session(conn, row, device)
                result = session_payload(conn, row)
                result["token"] = token
                result["session_token"] = token
                result["device_id"] = device_id
                return jsonify(result)

        except Exception:
            app.logger.exception("Trial activation failed.")
            return error(
                "Trial activation failed. Please try again.",
                500,
                "activation_error"
            )

    @bp.route("/api/client/login", methods=["POST"])
    def client_login():
        data = request.get_json(silent=True) or {}
        username = str(data.get("username") or "").strip()
        password = str(data.get("password") or "")

        if not username or not password:
            return error("Username and password are required.")

        device = device_headers()
        if not device["device_id"]:
            return error("Device ID is required.")

        try:
            with database() as conn:
                row = execute(
                    conn,
                    "SELECT * FROM accounts WHERE username = ? LIMIT 1",
                    (username,)
                ).fetchone()

                if not row or not verify_password(
                    password, row["password_hash"]
                ):
                    return error(
                        "Incorrect username or password.",
                        401,
                        "invalid_login"
                    )

                row = expire_if_needed(conn, row)
                status = account_status(row)

                if status != "active":
                    return error(
                        "Account cannot connect: " + status, 403, status
                    )

                try:
                    register_device(conn, row, device)
                except ValueError as exc:
                    return error(str(exc), 403, "device_limit")

                token = create_session(conn, row, device)
                result = session_payload(conn, row)
                result["token"] = token
                result["session_token"] = token
                return jsonify(result)

        except Exception:
            app.logger.exception("Client login failed.")
            return error("Login failed. Please try again.", 500)

    # ---------------------------------------------------------
    # AUTHENTICATED ROUTES
    # ---------------------------------------------------------

    @bp.route("/api/client/session", methods=["GET"])
    def client_session():
        try:
            with database() as conn:
                row, token = authenticated(conn)
                if not row:
                    return error(
                        "Session is invalid or expired.",
                        401,
                        "invalid_session"
                    )
                return jsonify(session_payload(conn, row))
        except Exception:
            app.logger.exception("Session request failed.")
            return error("Could not load session.", 500)

    @bp.route("/api/client/profile", methods=["GET"])
    def client_profile():
        try:
            with database() as conn:
                row, token = authenticated(conn)
                if not row:
                    return error("Authentication required.", 401)
                return jsonify({
                    "success": True,
                    "profile": profile_data(conn, row)
                })
        except Exception:
            app.logger.exception("Profile request failed.")
            return error("Could not load profile.", 500)

    @bp.route("/api/client/update", methods=["GET"])
    def client_update():
        return jsonify({"success": True, "available": False})

    # ---------------------------------------------------------
    # CUMULATIVE TRAFFIC REPORTING
    # ---------------------------------------------------------

    @bp.route("/api/client/usage", methods=["POST"])
    def client_usage():
        data = request.get_json(silent=True) or {}

        session_id = str(data.get("session_id") or "").strip()
        device_id = normalize_device_id(
            data.get("device_id") or request.headers.get("X-Device-Id")
        )

        try:
            upload_total = int(data.get("upload_total", -1))
            download_total = int(data.get("download_total", -1))
        except (ValueError, TypeError, OverflowError):
            return error("Invalid traffic counters.")

        if not session_id or len(session_id) > 160:
            return error("A valid usage session ID is required.")

        if not device_id:
            return error("Device ID is required.")

        if upload_total < 0 or download_total < 0:
            return error("Traffic counters cannot be negative.")

        try:
            with database() as conn:
                row, token = authenticated(conn)

                if not row:
                    return error("Authentication required.", 401)

                session_device = normalize_device_id(
                    request.headers.get("X-Device-Id")
                )

                if session_device != device_id:
                    return error("Device ID does not match.", 403)

                # Each tunnel connection has its own session_id.
                # Store the last cumulative counters for that connection.
                execute(
                    conn,
                    """
                    CREATE TABLE IF NOT EXISTS client_usage_counters (
                        session_id TEXT PRIMARY KEY,
                        account_id BIGINT NOT NULL,
                        device_id TEXT NOT NULL,
                        upload_total BIGINT NOT NULL DEFAULT 0,
                        download_total BIGINT NOT NULL DEFAULT 0,
                        updated_at TEXT
                    )
                    """
                )

                previous = execute(
                    conn,
                    """
                    SELECT * FROM client_usage_counters
                    WHERE session_id = ? LIMIT 1
                    """,
                    (session_id,)
                ).fetchone()

                if previous:
                    if (
                        int(previous["account_id"]) != int(row["id"])
                        or normalize_device_id(previous["device_id"]) != device_id
                    ):
                        return error(
                            "Usage session does not belong to this device.",
                            403
                        )

                    old_upload = int(previous["upload_total"] or 0)
                    old_download = int(previous["download_total"] or 0)

                    # Only count increases. Repeated or older reports
                    # therefore cannot add the same bytes again.
                    new_upload = max(old_upload, upload_total)
                    new_download = max(old_download, download_total)

                    upload_delta = new_upload - old_upload
                    download_delta = new_download - old_download

                    execute(
                        conn,
                        """
                        UPDATE client_usage_counters
                        SET upload_total = ?,
                            download_total = ?,
                            updated_at = ?
                        WHERE session_id = ?
                        """,
                        (
                            new_upload,
                            new_download,
                            now(),
                            session_id
                        )
                    )
                else:
                    upload_delta = upload_total
                    download_delta = download_total

                    execute(
                        conn,
                        """
                        INSERT INTO client_usage_counters
                        (
                            session_id, account_id, device_id,
                            upload_total, download_total, updated_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            session_id,
                            row["id"],
                            device_id,
                            upload_total,
                            download_total,
                            now()
                        )
                    )

                added = upload_delta + download_delta

                if added > 0:
                    execute(
                        conn,
                        """
                        UPDATE accounts
                        SET traffic_used_bytes =
                            COALESCE(traffic_used_bytes, 0) + ?
                        WHERE id = ?
                        """,
                        (added, row["id"])
                    )

                updated = account_by_id(conn, row["id"])
                status = account_status(updated)
                quota = int(updated["quota_bytes"] or 0)
                used = int(updated["traffic_used_bytes"] or 0)

                return jsonify({
                    "success": True,
                    "upload_added": upload_delta,
                    "download_added": download_delta,
                    "added_bytes": added,
                    "traffic_used_bytes": used,
                    "quota_bytes": quota,
                    "quota_reached": status == "quota_reached",
                    "can_connect": status == "active",
                    "profile": profile_data(conn, updated)
                })

        except Exception:
            app.logger.exception("Client usage report failed.")
            return error("Could not record traffic usage.", 500)

    @bp.route("/api/client/logout", methods=["POST"])
    def client_logout():
        token = bearer_token()
        if not token:
            return jsonify({"success": True})

        try:
            with database() as conn:
                execute(
                    conn,
                    "DELETE FROM client_sessions WHERE session_token = ?",
                    (token,)
                )
            return jsonify({"success": True})
        except Exception:
            app.logger.exception("Logout failed.")
            return error("Logout failed.", 500)

    @bp.route("/api/client/heartbeat", methods=["POST"])
    def client_heartbeat():
        try:
            with database() as conn:
                row, token = authenticated(conn)
                if not row:
                    return error("Authentication required.", 401)

                status = account_status(row)

                return jsonify({
                    "success": True,
                    "can_connect": status == "active",
                    "blocked_reason": None if status == "active" else status,
                    "profile": profile_data(conn, row)
                })
        except Exception:
            app.logger.exception("Heartbeat failed.")
            return error("Heartbeat failed.", 500)

    @bp.route("/api/client/devices/release", methods=["POST"])
    def release_device():
        data = request.get_json(silent=True) or {}
        device_id = normalize_device_id(data.get("device_id"))

        if not device_id:
            return error("Device ID is required.")

        try:
            with database() as conn:
                row, token = authenticated(conn)
                if not row:
                    return error("Authentication required.", 401)

                current_device = normalize_device_id(
                    request.headers.get("X-Device-Id")
                )

                if device_id == current_device:
                    return error(
                        "You cannot release the device currently in use."
                    )

                execute(
                    conn,
                    """
                    DELETE FROM client_sessions
                    WHERE account_id = ? AND device_id = ?
                    """,
                    (row["id"], device_id)
                )

                result = execute(
                    conn,
                    """
                    DELETE FROM client_devices
                    WHERE account_id = ? AND device_id = ?
                    """,
                    (row["id"], device_id)
                )

                if result.rowcount:
                    execute(
                        conn,
                        """
                        UPDATE accounts
                        SET device_id = NULL,
                            device_name = NULL,
                            device_activated_at = NULL
                        WHERE id = ? AND device_id = ?
                        """,
                        (row["id"], device_id)
                    )

                return jsonify({
                    "success": True,
                    "released": result.rowcount > 0
                })

        except Exception:
            app.logger.exception("Device release failed.")
            return error("Could not release device.", 500)

    app.register_blueprint(bp)
