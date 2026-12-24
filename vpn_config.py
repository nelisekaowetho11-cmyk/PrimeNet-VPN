
import json
import base64
from urllib.parse import (
    urlparse,
    parse_qs,
    unquote
)


SUPPORTED_PROTOCOLS = {
    "VLESS",
    "VMESS",
    "TROJAN",
    "SHADOWSOCKS"
}

SUPPORTED_TRANSPORTS = {
    "tcp",
    "ws",
    "grpc",
    "httpupgrade",
    "xhttp"
}


def format_bytes(value):
    value = float(value or 0)

    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024:
            return f"{value:.2f} {unit}"
        value /= 1024

    return f"{value:.2f} PB"


def bytes_from_form(value, unit="MB"):
    try:
        amount = float(value or 0)
    except (ValueError, TypeError):
        raise ValueError("Invalid quota amount.")

    if amount < 0:
        raise ValueError("Quota cannot be negative.")

    multipliers = {
        "B": 1,
        "KB": 1024,
        "MB": 1024 ** 2,
        "GB": 1024 ** 3,
        "TB": 1024 ** 4
    }

    unit = str(unit).upper()

    if unit not in multipliers:
        raise ValueError("Invalid quota unit.")

    return int(amount * multipliers[unit])


def _as_bool(value):
    if isinstance(value, bool):
        return value

    return str(value or "").strip().lower() in (
        "1", "true", "yes", "on", "enabled"
    )


def _decode_vmess(link):
    encoded = link[8:].strip()

    try:
        padded = encoded + "=" * (-len(encoded) % 4)
        raw = base64.urlsafe_b64decode(padded)
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValueError("Invalid VMess configuration.")

    server = data.get("add")
    port = data.get("port")
    secret = data.get("id")

    if not server or not port or not secret:
        raise ValueError("VMess configuration is incomplete.")

    tls_value = str(data.get("tls", "none")).lower()
    security = "tls" if tls_value in ("tls", "true", "1") else "none"

    return {
        "protocol": "VMESS",
        "server": server,
        "port": int(port),
        "secret": secret,
        "transport": str(data.get("net", "tcp")).lower(),
        "security": security,
        "sni": data.get("sni", ""),
        "path": data.get("path", ""),
        "host": data.get("host", ""),
        "flow": "",
        "public_key": "",
        "short_id": "",
        "fingerprint": "",
        "alpn": "",
        "service_name": "",
        "method": "",
        "proxy": False,
        "proxy_port": 8080,
        "proxy_address": "",
        "payload": "",
        "mux": False,
        "name": data.get("ps", "VMess")
    }


def _decode_shadowsocks(link):
    value = link[len("ss://"):].split("#", 1)[0]

    try:
        if "@" not in value:
            padded = value + "=" * (-len(value) % 4)
            decoded = base64.urlsafe_b64decode(padded).decode()
            value = decoded

        credentials, address = value.rsplit("@", 1)

        if ":" not in credentials:
            padded = credentials + "=" * (-len(credentials) % 4)
            credentials = base64.urlsafe_b64decode(
                padded
            ).decode()

        method, secret = credentials.split(":", 1)
        parsed = urlparse("ss://" + address)

        server = parsed.hostname
        port = parsed.port

    except Exception:
        raise ValueError("Invalid Shadowsocks configuration.")

    if not server or not port or not method or not secret:
        raise ValueError("Shadowsocks configuration is incomplete.")

    return {
        "protocol": "SHADOWSOCKS",
        "server": server,
        "port": int(port),
        "secret": secret,
        "method": method,
        "transport": "tcp",
        "security": "none",
        "sni": "",
        "path": "",
        "host": "",
        "flow": "",
        "public_key": "",
        "short_id": "",
        "fingerprint": "",
        "alpn": "",
        "service_name": "",
        "proxy": False,
        "proxy_port": 8080,
        "proxy_address": "",
        "payload": "",
        "mux": False,
        "name": "Shadowsocks"
    }


def decode_config(value):
    link = str(value or "").strip()

    if not link:
        raise ValueError("Configuration is empty.")

    if link.startswith("vmess://"):
        return _decode_vmess(link)

    if link.startswith("ss://"):
        return _decode_shadowsocks(link)

    if link.startswith(("vless://", "trojan://")):
        protocol = (
            "VLESS" if link.startswith("vless://")
            else "TROJAN"
        )

        parsed = urlparse(link)
        query = parse_qs(parsed.query)

        secret = unquote(parsed.username or "")

        if not parsed.hostname or not parsed.port or not secret:
            raise ValueError("Configuration is incomplete.")

        return {
            "protocol": protocol,
            "server": parsed.hostname,
            "port": int(parsed.port),
            "secret": secret,
            "transport": query.get("type", ["tcp"])[0].lower(),
            "security": query.get("security", ["none"])[0].lower(),
            "sni": query.get("sni", [""])[0],
            "path": query.get("path", [""])[0],
            "host": query.get("host", [""])[0],
            "flow": query.get("flow", [""])[0],
            "public_key": query.get("pbk", [""])[0],
            "short_id": query.get("sid", [""])[0],
            "fingerprint": query.get("fp", [""])[0],
            "alpn": query.get("alpn", [""])[0],
            "service_name": query.get("serviceName", [""])[0],
            "method": "",
            "proxy": False,
            "proxy_port": 8080,
            "proxy_address": "",
            "payload": "",
            "mux": False,
            "name": unquote(parsed.fragment or protocol)
        }

    raise ValueError("Unsupported VPN configuration link.")


def make_config(data):
    data = dict(data or {})

    protocol = str(data.get("protocol", "")).strip().upper()

    if protocol not in SUPPORTED_PROTOCOLS:
        raise ValueError("Unsupported protocol.")

    server = str(
        data.get("server")
        or data.get("address")
        or data.get("add")
        or ""
    ).strip()

    secret = str(
        data.get("secret")
        or data.get("uuid")
        or data.get("id")
        or data.get("password")
        or ""
    ).strip()

    try:
        port = int(data.get("port"))
    except (ValueError, TypeError):
        raise ValueError("Invalid server port.")

    if not server:
        raise ValueError("Server address is required.")

    if not 1 <= port <= 65535:
        raise ValueError("Invalid server port.")

    if not secret:
        raise ValueError("VPN secret is required.")

    transport = str(data.get("transport", "tcp")).strip().lower()
    security = str(data.get("security", "none")).strip().lower()

    if transport not in SUPPORTED_TRANSPORTS:
        raise ValueError("Unsupported transport.")

    if security not in ("none", "tls", "reality"):
        raise ValueError("Unsupported security.")

    if protocol == "SHADOWSOCKS":
        security = "none"
        transport = "tcp"

        if not data.get("method"):
            raise ValueError("Shadowsocks method is required.")

    if security == "reality":
        if protocol != "VLESS":
            raise ValueError("REALITY is supported only for VLESS.")

        if not data.get("public_key"):
            raise ValueError("REALITY public key is required.")

    if security == "tls" and not data.get("sni"):
        raise ValueError("TLS SNI is required.")

    if transport == "grpc" and not data.get("service_name"):
        raise ValueError("gRPC service name is required.")

    try:
        proxy_port = int(data.get("proxy_port") or 8080)
    except (ValueError, TypeError):
        raise ValueError("Invalid proxy port.")

    if not 1 <= proxy_port <= 65535:
        raise ValueError("Invalid proxy port.")

    result = {
        "protocol": protocol,
        "server": server,
        "port": port,
        "secret": secret,
        "transport": transport,
        "security": security,
        "sni": str(data.get("sni", "") or "").strip(),
        "path": str(data.get("path", "") or ""),
        "host": str(data.get("host", "") or "").strip(),
        "flow": str(data.get("flow", "") or "").strip(),
        "public_key": str(data.get("public_key", "") or "").strip(),
        "short_id": str(data.get("short_id", "") or "").strip(),
        "fingerprint": str(data.get("fingerprint", "") or "").strip(),
        "alpn": str(data.get("alpn", "") or "").strip(),
        "service_name": str(data.get("service_name", "") or "").strip(),
        "method": str(data.get("method", "") or "").strip(),
        "proxy": _as_bool(data.get("proxy")),
        "proxy_port": proxy_port,
        "proxy_address": str(data.get("proxy_address", "") or "").strip(),
        "payload": str(data.get("payload", "") or ""),
        "credential_field": str(
            data.get("credential_field", "") or ""
        ).strip(),
        "mux": _as_bool(data.get("mux"))
    }

    # Preserve optional panel fields without silently discarding them.
    for field in (
        "proxy_username",
        "proxy_password",
        "proxy_type",
        "header_type",
        "seed",
        "grpc_mode",
        "spider_x"
    ):
        if field in data:
            result[field] = data[field]

    if result["proxy"] and not result["proxy_address"]:
        raise ValueError(
            "Proxy is enabled but its address is missing."
        )

    return result


# -------------------------------------------------------------
# PROXY CONFIGURATION
# -------------------------------------------------------------

def _parse_proxy_address(data):
    """
    Accepts:
      host:port
      http://host:port
      https://host:port
      socks5://host:port

    Proxy credentials may be included in the URL or supplied
    separately as proxy_username and proxy_password.
    """

    address = str(data.get("proxy_address") or "").strip()

    if not address:
        raise ValueError("Proxy address is required.")

    if "://" not in address:
        address = "http://" + address

    try:
        parsed = urlparse(address)

        host = parsed.hostname
        port = parsed.port or int(data.get("proxy_port") or 8080)

    except Exception:
        raise ValueError("Invalid proxy address.")

    if not host:
        raise ValueError("Proxy host is missing.")

    if not 1 <= int(port) <= 65535:
        raise ValueError("Invalid proxy port.")

    scheme = parsed.scheme.lower()

    if scheme in ("http", "https"):
        proxy_type = "http"
    elif scheme in ("socks5", "socks"):
        proxy_type = "socks"
    else:
        raise ValueError("Unsupported proxy type.")

    username = (
        unquote(parsed.username)
        if parsed.username
        else str(data.get("proxy_username") or "")
    )

    password = (
        unquote(parsed.password)
        if parsed.password
        else str(data.get("proxy_password") or "")
    )

    result = {
        "type": proxy_type,
        "tag": "prime-proxy",
        "server": host,
        "server_port": int(port)
    }

    if username:
        result["username"] = username

    if password:
        result["password"] = password

    if scheme == "https":
        result["tls"] = {
            "enabled": True,
            "server_name": host
        }

    return result


# -------------------------------------------------------------
# SING-BOX TRANSPORT AND TLS
# -------------------------------------------------------------

def _build_transport(data):
    transport = str(data.get("transport", "tcp")).lower()

    if transport == "tcp":
        return None

    if transport == "ws":
        result = {
            "type": "ws"
        }

        path = str(data.get("path") or "")
        host = str(data.get("host") or "").strip()

        if path:
            result["path"] = path

        if host:
            result["headers"] = {
                "Host": host
            }

        return result

    if transport == "grpc":
        service_name = str(data.get("service_name") or "").strip()

        if not service_name:
            raise ValueError("gRPC service name is required.")

        return {
            "type": "grpc",
            "service_name": service_name
        }

    if transport == "httpupgrade":
        result = {
            "type": "httpupgrade"
        }

        path = str(data.get("path") or "")
        host = str(data.get("host") or "").strip()

        if path:
            result["path"] = path

        if host:
            result["headers"] = {
                "Host": host
            }

        return result

    if transport == "xhttp":
        raise ValueError(
            "XHTTP is not generated by this sing-box configuration builder."
        )

    raise ValueError("Unsupported transport.")


def _build_tls(data):
    security = str(data.get("security", "none")).lower()

    if security == "none":
        return None

    sni = str(data.get("sni") or "").strip()

    if not sni:
        raise ValueError("TLS server name is required.")

    tls = {
        "enabled": True,
        "server_name": sni
    }

    fingerprint = str(data.get("fingerprint") or "").strip()

    if fingerprint:
        tls["utls"] = {
            "enabled": True,
            "fingerprint": fingerprint
        }

    alpn = str(data.get("alpn") or "").strip()

    if alpn:
        tls["alpn"] = [
            item.strip()
            for item in alpn.split(",")
            if item.strip()
        ]

    if security == "reality":
        if not data.get("public_key"):
            raise ValueError("REALITY public key is required.")

        reality = {
            "enabled": True,
            "public_key": str(data["public_key"]).strip()
        }

        short_id = str(data.get("short_id") or "").strip()

        if short_id:
            reality["short_id"] = short_id

        tls["reality"] = reality

    return tls


# -------------------------------------------------------------
# SING-BOX OUTBOUND GENERATION
# -------------------------------------------------------------

def build_outbound(data, account_id):
    """
    Builds the VPN server outbound.

    If a proxy is enabled, the VPN outbound references the proxy
    using sing-box's detour field. The proxy outbound itself is
    returned separately by build_outbounds().
    """

    data = make_config(data)

    protocol = data["protocol"]
    tag = "prime-server-" + str(account_id)

    outbound = {
        "tag": tag,
        "server": data["server"],
        "server_port": data["port"]
    }

    if protocol == "VLESS":
        outbound["type"] = "vless"
        outbound["uuid"] = data["secret"]

        if data.get("flow"):
            outbound["flow"] = data["flow"]

    elif protocol == "VMESS":
        outbound["type"] = "vmess"
        outbound["uuid"] = data["secret"]
        outbound["security"] = "auto"

    elif protocol == "TROJAN":
        outbound["type"] = "trojan"
        outbound["password"] = data["secret"]

    elif protocol == "SHADOWSOCKS":
        outbound["type"] = "shadowsocks"
        outbound["method"] = data["method"]
        outbound["password"] = data["secret"]

    tls = _build_tls(data)

    if tls:
        outbound["tls"] = tls

    transport = _build_transport(data)

    if transport:
        outbound["transport"] = transport

    if data.get("mux"):
        outbound["multiplex"] = {
            "enabled": True
        }

    if data.get("proxy"):
        outbound["detour"] = "prime-proxy"

    return outbound


def build_outbounds(data, account_id):
    """
    Returns all outbounds needed by the account.

    Order:
      1. Optional proxy outbound.
      2. VPN server outbound.

    The caller must put this complete list into the sing-box
    configuration's top-level 'outbounds' array.
    """

    data = make_config(data)

    result = []

    if data.get("proxy"):
        result.append(_parse_proxy_address(data))

    result.append(build_outbound(data, account_id))

    return result


def build_sing_box_config(data, account_id):
    """
    Builds a minimal complete sing-box configuration containing
    the generated proxy and VPN outbounds.

    This helper does not replace the app's TUN, DNS, or routing
    configuration. Those remain the responsibility of HomeScreen.
    """

    return {
        "outbounds": build_outbounds(data, account_id)
    }
