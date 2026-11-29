
import base64
import json
from urllib.parse import (
    urlparse,
    parse_qs,
    quote,
    unquote,
    urlencode
)


def format_bytes(value):
    try:
        value = max(0, float(value or 0))
    except (ValueError, TypeError):
        value = 0

    units = ["B", "KB", "MB", "GB", "TB", "PB"]

    for unit in units:
        if value < 1024 or unit == "PB":
            return f"{value:.2f} {unit}"
        value /= 1024

    return f"{value:.2f} PB"


def bytes_from_form(amount, unit):
    try:
        amount = float(amount or 0)
    except (ValueError, TypeError):
        raise ValueError("Invalid quota amount.")

    if amount < 0:
        raise ValueError("Quota cannot be negative.")

    multipliers = {
        "MB": 1024 ** 2,
        "GB": 1024 ** 3,
        "TB": 1024 ** 4
    }

    unit = str(unit or "GB").upper()

    if unit not in multipliers:
        raise ValueError("Invalid quota unit.")

    return int(amount * multipliers[unit])


def _decode_base64(value):
    value = str(value or "").strip()

    if not value:
        raise ValueError("Empty Base64 value.")

    value = value.replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)

    return base64.b64decode(value).decode("utf-8")


def _encode_base64(value):
    return base64.b64encode(
        value.encode("utf-8")
    ).decode("ascii")


def _parse_port(value):
    try:
        port = int(value)
    except (ValueError, TypeError):
        raise ValueError("Invalid server port.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    return port


def _parse_authority(authority):
    parsed = urlparse("//" + authority)

    if not parsed.hostname or not parsed.port:
        raise ValueError("Invalid server address.")

    return parsed.hostname, _parse_port(parsed.port)


def _parse_query(query):
    return {
        key: values[-1]
        for key, values in parse_qs(
            query,
            keep_blank_values=True
        ).items()
    }


def _parse_uri(link):
    parsed = urlparse(link)

    protocol = parsed.scheme.upper()

    if protocol not in ("VLESS", "TROJAN"):
        raise ValueError("Unsupported URI protocol.")

    if not parsed.hostname or not parsed.port:
        raise ValueError("Configuration is missing server or port.")

    secret = unquote(parsed.username or "")

    if not secret:
        raise ValueError("Configuration credential is missing.")

    query = _parse_query(parsed.query)

    security = query.get("security", "none").lower()
    transport = query.get("type", "tcp").lower()

    config = {
        "protocol": protocol,
        "mode": "clipboard",
        "profile_name": unquote(parsed.fragment or ""),
        "server": parsed.hostname,
        "port": _parse_port(parsed.port),
        "secret": secret,
        "transport": transport,
        "security": security,
        "sni": query.get("sni", ""),
        "host": query.get("host", ""),
        "path": query.get("path", ""),
        "flow": query.get("flow", ""),
        "public_key": query.get("pbk", ""),
        "short_id": query.get("sid", ""),
        "fingerprint": query.get("fp", ""),
        "ALPN": query.get("alpn", ""),
        "service_name": query.get("serviceName", ""),
        "encryption": query.get("encryption", ""),
        "mux": "false"
    }

    if security == "reality" and protocol != "VLESS":
        raise ValueError("REALITY is only supported for VLESS.")

    if security == "reality" and not config["public_key"]:
        raise ValueError("REALITY public key is missing.")

    return config


def _parse_vmess(link):
    encoded = link[len("vmess://"):].strip()

    data = json.loads(_decode_base64(encoded))

    server = data.get("add") or data.get("server")
    port = data.get("port")
    secret = data.get("id") or data.get("uuid")

    if not server or not port or not secret:
        raise ValueError("VMess configuration is incomplete.")

    return {
        "protocol": "VMESS",
        "mode": "clipboard",
        "profile_name": data.get("ps", "VMess Account"),
        "server": str(server),
        "port": _parse_port(port),
        "secret": str(secret),
        "transport": str(data.get("net", "tcp")).lower(),
        "security": str(data.get("tls", "none")).lower(),
        "sni": data.get("sni", ""),
        "host": data.get("host", ""),
        "path": data.get("path", ""),
        "flow": "",
        "public_key": "",
        "short_id": "",
        "fingerprint": "",
        "ALPN": data.get("alpn", ""),
        "service_name": "",
        "alter_id": data.get("aid", "0"),
        "encryption": data.get("scy", "auto"),
        "mux": "false"
    }


def _parse_shadowsocks(link):
    value = link[len("ss://"):].strip()

    fragment = ""
    if "#" in value:
        value, fragment = value.split("#", 1)

    value = value.split("?", 1)[0]

    if "@" not in value:
        decoded = _decode_base64(value)
        value = decoded

    if "@" not in value:
        raise ValueError("Invalid Shadowsocks link.")

    credentials, server_part = value.rsplit("@", 1)

    if ":" not in credentials:
        credentials = _decode_base64(credentials)

    method, password = credentials.split(":", 1)

    if not method or not password:
        raise ValueError("Shadowsocks method or password is missing.")

    server, port = _parse_authority(server_part)

    return {
        "protocol": "SHADOWSOCKS",
        "mode": "clipboard",
        "profile_name": unquote(fragment) or "Shadowsocks Account",
        "server": server,
        "port": port,
        "secret": password,
        "method": method,
        "transport": "tcp",
        "security": "none",
        "sni": "",
        "host": "",
        "path": "",
        "flow": "",
        "public_key": "",
        "short_id": "",
        "fingerprint": "",
        "ALPN": "",
        "service_name": "",
        "mux": "false"
    }


def decode_config(link):
    if not isinstance(link, str):
        return None

    link = link.strip()

    if not link or len(link) > 50000:
        return None

    try:
        if link.startswith("vmess://"):
            return _parse_vmess(link)

        if link.startswith("vless://"):
            return _parse_uri(link)

        if link.startswith("trojan://"):
            return _parse_uri(link)

        if link.startswith("ss://"):
            return _parse_shadowsocks(link)

    except Exception:
        return None

    return None


def make_config(config):
    if not isinstance(config, dict):
        return None

    try:
        protocol = str(config.get("protocol", "")).upper()

        server = str(config.get("server", "")).strip()
        port = _parse_port(config.get("port"))
        secret = str(config.get("secret", "")).strip()

        if not server or not secret:
            return None

        name = str(
            config.get("profile_name") or "PRIME NET VPN"
        )

        if protocol == "VLESS":
            query = {
                "type": config.get("transport", "tcp"),
                "security": config.get("security", "none")
            }

            optional = {
                "sni": "sni",
                "host": "host",
                "path": "path",
                "flow": "flow",
                "public_key": "pbk",
                "short_id": "sid",
                "fingerprint": "fp",
                "ALPN": "alpn",
                "service_name": "serviceName"
            }

            for source, target in optional.items():
                value = str(config.get(source, "") or "").strip()
                if value:
                    query[target] = value

            query_string = urlencode(query)

            return (
                f"vless://{quote(secret, safe='')}"
                f"@{server}:{port}?{query_string}"
                f"#{quote(name)}"
            )

        if protocol == "TROJAN":
            query = {
                "type": config.get("transport", "tcp"),
                "security": config.get("security", "tls")
            }

            optional = {
                "sni": "sni",
                "host": "host",
                "path": "path",
                "ALPN": "alpn",
                "service_name": "serviceName"
            }

            for source, target in optional.items():
                value = str(config.get(source, "") or "").strip()
                if value:
                    query[target] = value

            return (
                f"trojan://{quote(secret, safe='')}"
                f"@{server}:{port}?{urlencode(query)}"
                f"#{quote(name)}"
            )

        if protocol == "VMESS":
            data = {
                "v": "2",
                "ps": name,
                "add": server,
                "port": str(port),
                "id": secret,
                "aid": str(config.get("alter_id", "0")),
                "scy": str(config.get("encryption", "auto")),
                "net": str(config.get("transport", "tcp")),
                "type": "none",
                "host": str(config.get("host", "")),
                "path": str(config.get("path", "")),
                "tls": (
                    "tls"
                    if config.get("security") == "tls"
                    else ""
                ),
                "sni": str(config.get("sni", "")),
                "alpn": str(config.get("ALPN", ""))
            }

            encoded = _encode_base64(
                json.dumps(data, separators=(",", ":"))
            )

            return "vmess://" + encoded

        if protocol == "SHADOWSOCKS":
            method = str(config.get("method", "")).strip()

            if not method:
                return None

            credentials = f"{method}:{secret}"
            encoded = _encode_base64(credentials)

            return (
                f"ss://{encoded}@{server}:{port}"
                f"#{quote(name)}"
            )

    except Exception:
        return None

    return None
