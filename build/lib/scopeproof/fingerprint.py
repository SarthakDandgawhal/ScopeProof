"""Protocol-aware service and version fingerprinting for open TCP ports.

The probes are intentionally lightweight and non-destructive: HTTP GET, TLS handshake,
SSH/FTP/SMTP/MySQL banners, SMB2 negotiate, and X.224/RDP negotiation. No authentication
bypass, brute force, or exploit traffic is sent during fingerprinting.
"""

from __future__ import annotations

import html
import re
import socket
import ssl
import struct
from typing import Any

from .constants import (
    DEFAULT_USER_AGENT,
    HTTP_PROBE_PORTS,
    PORT_SERVICE_HINTS,
    TLS_PORTS,
)
from .cpe import cpe_string

MAX_HTTP_BYTES = 48 * 1024


# ---------------------------------------------------------------------------
# CPE derivation
# ---------------------------------------------------------------------------

def os_to_cpe(os_hint: str | None) -> tuple[str | None, str]:
    """Map a human OS hint to an NVD-compatible OS CPE and platform label."""
    if not os_hint:
        return None, "unknown"
    text = re.sub(r"\s+", " ", str(os_hint)).strip().lower()
    if not text:
        return None, "unknown"

    windows_builds = {
        "2025": "windows_server_2025",
        "2022": "windows_server_2022",
        "2019": "windows_server_2019",
        "2016": "windows_server_2016",
        "2012": "windows_server_2012",
        "2008": "windows_server_2008",
    }
    if "windows" in text:
        if "server" in text:
            for year, product in windows_builds.items():
                if year in text:
                    return cpe_string("o", "microsoft", product, "-"), "windows"
        for version in ("11", "10", "8.1", "7"):
            if re.search(rf"windows\s+{re.escape(version)}(?!\d)", text):
                product = f"windows_{version.replace('.', '_')}"
                return cpe_string("o", "microsoft", product, "-"), "windows"
        return None, "windows"

    linux_patterns: list[tuple[str, str, str, str]] = [
        (r"ubuntu(?:\s+linux)?\s*(\d{2}\.\d{2})", "canonical", "ubuntu_linux", "linux"),
        (r"debian(?:\s+gnu/linux)?\s*(\d+(?:\.\d+)?)", "debian", "debian_linux", "linux"),
        (r"alpine(?:\s+linux)?\s*(\d+\.\d+(?:\.\d+)?)", "alpinelinux", "alpine_linux", "linux"),
        (r"(?:centos)(?:\s+linux)?\s*(\d+(?:\.\d+)?)", "centos", "centos", "linux"),
        (r"(?:red\s*hat\s+enterprise\s+linux|rhel)\s*(\d+(?:\.\d+)?)", "redhat", "enterprise_linux", "linux"),
        (r"rocky(?:\s+linux)?\s*(\d+(?:\.\d+)?)", "resf", "rocky_linux", "linux"),
        (r"fedora(?:\s+linux)?\s*(\d+)", "fedoraproject", "fedora", "linux"),
    ]
    for pattern, vendor, product, platform in linux_patterns:
        match = re.search(pattern, text)
        if match:
            return cpe_string("o", vendor, product, match.group(1)), platform
    if any(word in text for word in ("ubuntu", "debian", "linux", "alpine", "centos", "rhel", "fedora")):
        return None, "linux"
    if "macos" in text or "mac os" in text or "os x" in text:
        return None, "macos"
    return None, "unknown"


_SERVICE_CPE_MAP: dict[str, tuple[str, str, str]] = {
    "microsoft iis": ("microsoft", "internet_information_services", "Microsoft IIS"),
    "apache httpd": ("apache", "http_server", "Apache httpd"),
    "openssh": ("openbsd", "openssh", "OpenSSH"),
    "samba": ("samba", "samba", "Samba"),
    "vsftpd": ("vsftpd", "vsftpd", "vsftpd"),
    "proftpd": ("proftpd", "proftpd", "ProFTPD"),
    "pure-ftpd": ("pure-ftpd", "pure-ftpd", "Pure-FTPd"),
    "nginx": ("f5", "nginx", "nginx"),
    "mysql": ("oracle", "mysql", "MySQL"),
    "mariadb": ("mariadb", "mariadb", "MariaDB"),
    "postgresql": ("postgresql", "postgresql", "PostgreSQL"),
    "redis": ("redis", "redis", "Redis"),
    "mongodb": ("mongodb", "mongodb", "MongoDB"),
    "elasticsearch": ("elastic", "elasticsearch", "Elasticsearch"),
    "postfix": ("postfix", "postfix", "Postfix"),
    "exim": ("exim", "exim", "Exim"),
    "sendmail": ("sendmail", "sendmail", "Sendmail"),
    "apache tomcat": ("apache", "tomcat", "Apache Tomcat"),
    "tomcat": ("apache", "tomcat", "Apache Tomcat"),
    "jetty": ("eclipse", "jetty", "Jetty"),
    "lighttpd": ("lighttpd", "lighttpd", "lighttpd"),
    "caddy": ("caddyserver", "caddy", "Caddy"),
    "dropbear": ("matt_johnston", "dropbear", "Dropbear"),
}


def service_cpe_for(product: str, version: str) -> str | None:
    """Return a service-role CPE for a known product/version pair, if available."""
    key = str(product or "").strip().lower()
    ver = str(version or "").strip()
    if not key or not ver or key not in _SERVICE_CPE_MAP:
        return None
    vendor, cpe_product, _ = _SERVICE_CPE_MAP[key]
    return cpe_string("a", vendor, cpe_product, ver)


def _add_cpe(bucket: list[dict[str, Any]], seen: set[str], cpe: str | None, role: str,
             source: str, confidence: str) -> None:
    if cpe and cpe not in seen:
        seen.add(cpe)
        bucket.append({"cpe": cpe, "role": role, "source": source, "confidence": confidence})


def build_service_cpes(service: dict[str, Any], os_hint: str | None) -> list[dict[str, Any]]:
    """Build the ordered asset CPE stack: service, OS, then inferred runtime."""
    cpes: list[dict[str, Any]] = []
    seen: set[str] = set()
    product = str(service.get("product") or "")
    version = str(service.get("version") or "")

    svc_cpe = service_cpe_for(product, version)
    _add_cpe(cpes, seen, svc_cpe, "service", "fingerprint", str(service.get("confidence") or "medium"))

    os_cpe, platform = os_to_cpe(os_hint)
    _add_cpe(cpes, seen, os_cpe, "os", "os_hint", "high")
    if platform != "unknown":
        service["platform"] = platform
    elif not service.get("platform"):
        service["platform"] = "unknown"

    # Conservative in-box runtime inference. This is deliberately narrow: only
    # the IIS 10.0 + modern Windows Server pairing gets a .NET Framework CPE.
    lowered_os = str(os_hint or "").lower()
    if product.strip().lower() == "microsoft iis" and version == "10.0":
        if "windows server 2025" in lowered_os:
            _add_cpe(cpes, seen, cpe_string("a", "microsoft", ".net_framework", "4.8.1"), "stack", "inference", "medium")
        elif "windows server 2022" in lowered_os:
            _add_cpe(cpes, seen, cpe_string("a", "microsoft", ".net_framework", "4.8"), "stack", "inference", "medium")

    service["cpes"] = cpes
    return cpes


# ---------------------------------------------------------------------------
# Low-level socket helpers
# ---------------------------------------------------------------------------

def _recv_some(sock: socket.socket, timeout: float, max_bytes: int = 8192) -> bytes:
    sock.settimeout(timeout)
    chunks: list[bytes] = []
    total = 0
    while total < max_bytes:
        try:
            data = sock.recv(min(4096, max_bytes - total))
        except (socket.timeout, TimeoutError, ssl.SSLWantReadError, OSError):
            break
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if len(data) < 4096:
            # Most banners arrive in a single segment. A tiny grace read catches
            # the rest of an HTTP response body without waiting for the full timeout.
            sock.settimeout(min(0.25, timeout))
    return b"".join(chunks)


def _connect(ip: str, port: int, timeout: float) -> socket.socket:
    return socket.create_connection((ip, port), timeout=timeout)


def _wrap_tls(sock: socket.socket, host_header: str, timeout: float) -> tuple[socket.socket, dict[str, Any]]:
    context = ssl._create_unverified_context()
    server_hostname = host_header if host_header and not re.fullmatch(r"[\d.]+", host_header) else None
    tls_sock = context.wrap_socket(sock, server_hostname=server_hostname)
    tls_sock.settimeout(timeout)
    info = {"version": tls_sock.version(), "cipher": (tls_sock.cipher() or [None])[0]}
    return tls_sock, info


def _http_probe(ip: str, port: int, timeout: float, use_tls: bool, host_header: str | None = None) -> dict[str, Any] | None:
    host = host_header or ip
    sock: socket.socket | None = None
    try:
        sock = _connect(ip, port, timeout)
        tls_info: dict[str, Any] | None = None
        if use_tls:
            sock, tls_info = _wrap_tls(sock, host, timeout)
        request = (
            f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {DEFAULT_USER_AGENT}\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        sock.sendall(request)
        raw = _recv_some(sock, timeout, MAX_HTTP_BYTES)
        if not raw:
            return None
        head, _, body = raw.partition(b"\r\n\r\n")
        head_text = head.decode("iso-8859-1", errors="replace")
        first_line = head_text.splitlines()[0] if head_text else ""
        if not first_line.upper().startswith("HTTP/"):
            return None
        status_match = re.match(r"HTTP/\S+\s+(\d{3})\s*(.*)", first_line)
        status = int(status_match.group(1)) if status_match else 0
        reason = status_match.group(2).strip() if status_match else ""
        headers: dict[str, str] = {}
        for line in head_text.splitlines()[1:]:
            if ":" in line:
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()
        body_text = body[:8192].decode("utf-8", errors="replace")
        title_match = re.search(r"<title[^>]*>(.*?)</title>", body_text, re.I | re.S)
        title = html.unescape(re.sub(r"\s+", " ", title_match.group(1)).strip()) if title_match else ""
        return {
            "status": status,
            "reason": reason,
            "headers": headers,
            "title": title,
            "tls": tls_info,
        }
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _banner_probe(ip: str, port: int, timeout: float, max_bytes: int = 4096) -> bytes:
    sock: socket.socket | None = None
    try:
        sock = _connect(ip, port, timeout)
        return _recv_some(sock, timeout, max_bytes)
    except OSError:
        return b""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _send_probe(ip: str, port: int, payload: bytes, timeout: float, max_bytes: int = 4096) -> bytes:
    sock: socket.socket | None = None
    try:
        sock = _connect(ip, port, timeout)
        sock.sendall(payload)
        return _recv_some(sock, timeout, max_bytes)
    except OSError:
        return b""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Protocol parsers
# ---------------------------------------------------------------------------

def _base_service(port: int, service: str, product: str, version: str, confidence: str,
                  method: str, platform: str, banner: str, evidence: list[str],
                  tls: dict[str, Any] | None = None, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "port": int(port),
        "protocol": "tcp",
        "state": "open",
        "service": service,
        "product": product,
        "version": version,
        "confidence": confidence,
        "method": method,
        "platform": platform,
        "banner": banner,
        "evidence": evidence,
        "tls": tls,
        "extra": extra or {},
        "cpes": [],
        "cves": [],
        "exploit_modules": [],
        "excluded_cves": [],
        "excluded_count": 0,
        "risk_score": 0.0,
        "risk_label": "none",
        "notes": [],
    }


def _server_product(server: str) -> tuple[str, str]:
    """Parse a Server header into (product, version)."""
    value = str(server or "").strip()
    lower = value.lower()
    if not value:
        return "", ""
    patterns: list[tuple[str, str]] = [
        (r"microsoft-iis(?:/([\w.\-]+))?", "Microsoft IIS"),
        (r"microsoft-httpapi(?:/([\w.\-]+))?", "Microsoft HTTPAPI (http.sys)"),
        (r"apache(?:/([\w.\-]+))?", "Apache httpd"),
        (r"nginx(?:/([\w.\-]+))?", "nginx"),
        (r"lighttpd(?:/([\w.\-]+))?", "lighttpd"),
        (r"caddy(?:/([\w.\-]+))?", "Caddy"),
        (r"apache-coyote(?:/([\w.\-]+))?", "Apache Tomcat"),
        (r"jetty(?:\(([\w.\-]+)\)|/([\w.\-]+))?", "Jetty"),
        (r"tomcat(?:/([\w.\-]+))?", "Apache Tomcat"),
        (r"openssh(?:/([\w.\-]+))?", "OpenSSH"),
        (r"dropbear(?:_([\w.\-]+))?", "Dropbear"),
    ]
    for pattern, product in patterns:
        match = re.search(pattern, lower)
        if match:
            version = next((g for g in match.groups() if g), "") if match.groups() else ""
            return product, version
    # Generic "Product/1.2.3" Server header.
    generic = re.match(r"([A-Za-z][\w.\- ]*?)/([\w.\-]+)", value)
    if generic:
        return generic.group(1).strip(), generic.group(2)
    return value.split()[0], ""


def _parse_http(port: int, result: dict[str, Any], timeout: float, os_hint: str | None) -> dict[str, Any]:
    headers = result.get("headers") or {}
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    status = int(result.get("status") or 0)
    reason = result.get("reason") or ""
    title = result.get("title") or ""
    tls = result.get("tls")
    scheme = "https" if tls else "http"
    product, version = _server_product(server)
    service = "https" if tls else "http"
    if port in {5985, 5986}:
        service = "winrm"
    elif not product and port in {443, 8443, 9443}:
        service = "https"

    evidence = [f"HTTP {status} {reason}".strip()]
    if server:
        evidence.append(f"Server: {server}")
    if powered:
        evidence.append(f"X-Powered-By: {powered}")
    if title:
        evidence.append(f"Title: {title}")
    if port == 5985:
        evidence.append("Port 5985 is WinRM over HTTP")
    elif port == 5986:
        evidence.append("Port 5986 is WinRM over HTTPS")

    confidence = "high" if product and version else ("medium" if product else "low")
    if port in {5985, 5986} and product:
        confidence = "medium"
    extra: dict[str, Any] = {"http_status": status, "title": title, "server": server}
    if powered:
        extra["x_powered_by"] = powered
    if tls:
        extra["tls"] = tls

    platform = "windows" if product in {"Microsoft IIS", "Microsoft HTTPAPI (http.sys)"} else "unknown"
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    if "ubuntu" in server.lower() or "debian" in server.lower():
        extra["banner_os"] = "Ubuntu" if "ubuntu" in server.lower() else "Debian"
        if platform == "unknown":
            platform = "linux"
    elif product == "Apache httpd" and platform == "unknown":
        platform = "linux"

    return _base_service(
        port, service, product or "unknown", version, confidence,
        "https" if tls else "http", platform, server or f"HTTP {status}", evidence,
        tls=tls, extra=extra,
    )


def _parse_ssh(port: int, banner_text: str, os_hint: str | None) -> dict[str, Any]:
    line = banner_text.strip().splitlines()[0].strip()
    product, version = "SSH", ""
    match = re.search(r"OpenSSH_([^\s]+)", line)
    if match:
        product, version = "OpenSSH", match.group(1).rstrip(",")
    else:
        match = re.search(r"dropbear_([^\s]+)", line, re.I)
        if match:
            product, version = "Dropbear", match.group(1)
        elif "cisco" in line.lower():
            product = "Cisco SSH"
    evidence = [f"SSH banner: {line}"]
    extra: dict[str, Any] = {}
    platform = "linux" if product in {"OpenSSH", "Dropbear"} else "unknown"
    if "ubuntu" in line.lower():
        extra["banner_os"] = "Ubuntu"
        evidence.append("Ubuntu package suffix in banner")
    elif "debian" in line.lower():
        extra["banner_os"] = "Debian"
        evidence.append("Debian package suffix in banner")
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    return _base_service(
        port, "ssh", product, version, "high" if version else "medium", "ssh-banner",
        platform, line, evidence, extra=extra,
    )


def _parse_ftp(port: int, banner_text: str, os_hint: str | None) -> dict[str, Any]:
    line = banner_text.strip().splitlines()[0].strip()
    product, version = "FTP", ""
    match = re.search(r"vsftpd\s+([\w.\-]+)", line, re.I)
    if match:
        product, version = "vsftpd", match.group(1)
    else:
        match = re.search(r"ProFTPD\s+([\w.\-]+)", line, re.I)
        if match:
            product, version = "ProFTPD", match.group(1)
        elif "pure-ftpd" in line.lower():
            product = "Pure-FTPd"
        elif "microsoft ftp" in line.lower():
            product = "Microsoft FTP"
        elif "filezilla" in line.lower():
            product = "FileZilla Server"
    evidence = [f"FTP banner: {line}"]
    platform = "windows" if product == "Microsoft FTP" else ("linux" if product in {"vsftpd", "ProFTPD", "Pure-FTPd"} else "unknown")
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    return _base_service(
        port, "ftp", product, version, "high" if version else "medium", "ftp-banner",
        platform, line, evidence,
    )


def _parse_smtp(port: int, banner_text: str, os_hint: str | None) -> dict[str, Any]:
    line = banner_text.strip().splitlines()[0].strip()
    product, version = "SMTP", ""
    match = re.search(r"Postfix", line, re.I)
    if match:
        product = "Postfix"
    else:
        match = re.search(r"Exim\s+([\w.\-]+)", line, re.I)
        if match:
            product, version = "Exim", match.group(1)
        elif "sendmail" in line.lower():
            product = "Sendmail"
            vm = re.search(r"Sendmail\s+([\w.]+)", line, re.I)
            version = vm.group(1) if vm else ""
        elif "microsoft" in line.lower() and ("smtp" in line.lower() or "esmtp" in line.lower()):
            product = "Microsoft SMTP"
        elif "exchange" in line.lower():
            product = "Microsoft SMTP"
    evidence = [f"SMTP banner: {line}"]
    platform = "windows" if product == "Microsoft SMTP" else ("linux" if product in {"Postfix", "Exim", "Sendmail"} else "unknown")
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    return _base_service(
        port, "smtp", product, version, "high" if version else "medium", "smtp-banner",
        platform, line, evidence,
    )


def _parse_mysql(port: int, raw: bytes, os_hint: str | None) -> dict[str, Any]:
    version = ""
    match = re.search(rb"(\d+\.\d+\.\d+[A-Za-z0-9.\-]*)", raw[:128])
    if match:
        version = match.group(1).decode("ascii", errors="replace")
    evidence = ["MySQL protocol handshake"]
    if version:
        evidence.append(f"Server version: {version}")
    platform = "linux"
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    return _base_service(
        port, "mysql", "MySQL", version, "high" if version else "medium", "mysql-handshake",
        platform, f"MySQL {version}".strip(), evidence,
    )


def _smb2_negotiate_packet() -> bytes:
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"\x00" * 16
    body = struct.pack("<HHHHI", 36, 1, 1, 0, 0)
    body += bytes.fromhex("00112233445566778899aabbccddeeff")
    body += struct.pack("<IHH", 0, 0, 0)
    body += struct.pack("<H", 0x0311)
    smb = header + body
    return b"\x00" + len(smb).to_bytes(3, "big") + smb


def _parse_smb(port: int, raw: bytes, os_hint: str | None) -> dict[str, Any]:
    platform = "windows"
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    product = "Microsoft SMB" if platform == "windows" else ("Samba" if platform == "linux" else "SMB")
    if b"\xfeSMB" in raw:
        index = raw.find(b"\xfeSMB")
        dialect = ""
        try:
            value = struct.unpack_from("<H", raw, index + 64 + 4)[0]
            dialect = {0x0311: "3.1.1", 0x0302: "3.0.2", 0x0300: "3.0", 0x0210: "2.1", 0x0202: "2.0.2", 0x0200: "2.0"}.get(value, "")
        except struct.error:
            pass
        evidence = ["SMB2 negotiate response"]
        if dialect:
            evidence.append(f"SMB dialect {dialect} supported")
        return _base_service(
            port, "smb", product, "", "medium", "smb-negotiate", platform,
            "SMB negotiate response (SMB2/3)", evidence,
            extra={"dialect": dialect} if dialect else {},
        )
    if b"\xffSMB" in raw:
        return _base_service(
            port, "smb", product, "", "medium", "smb-negotiate", platform,
            "SMB negotiate response (SMB1)", ["SMB1 negotiate response"],
        )
    return _port_fallback(port, os_hint)


def _parse_rdp(port: int, raw: bytes, os_hint: str | None) -> dict[str, Any]:
    if not raw.startswith(b"\x03\x00"):
        return _port_fallback(port, os_hint)
    platform = "windows"
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    product = "Microsoft RDP" if platform == "windows" else "RDP"
    return _base_service(
        port, "rdp", product, "", "medium", "rdp-negotiate", platform,
        "RDP negotiation response (X.224)",
        ["X.224 connection confirm", "RDP negotiation response"],
    )


def _port_fallback(port: int, os_hint: str | None) -> dict[str, Any]:
    hint = PORT_SERVICE_HINTS.get(port)
    platform = "unknown"
    if os_hint:
        _, hint_platform = os_to_cpe(os_hint)
        if hint_platform != "unknown":
            platform = hint_platform
    if not hint:
        return _base_service(
            port, "unknown", "unknown", "", "low", "no-response", platform, "",
            ["Port accepted a TCP connection; no protocol banner was returned"],
        )
    service, label = hint
    product = "unknown"
    if label in {"Microsoft RDP", "Microsoft SQL Server"}:
        product = label
        platform = "windows" if platform == "unknown" else platform
    return _base_service(
        port, service, product, "", "low", "port-heuristic", platform, "",
        [f"Port {port} is conventionally used by {label} (no banner observed)"],
        extra={"port_label": label},
    )


# ---------------------------------------------------------------------------
# Public fingerprinting entry point
# ---------------------------------------------------------------------------

def fingerprint_service(ip: str, port: int, timeout: float = 1.5, os_hint: str | None = None) -> dict[str, Any]:
    """Fingerprint one open TCP port and return a report-ready service record."""
    service: dict[str, Any] | None = None

    if port in TLS_PORTS:
        result = _http_probe(ip, port, timeout, use_tls=True)
        if result:
            service = _parse_http(port, result, timeout, os_hint)
        elif port != 5986:
            result = _http_probe(ip, port, timeout, use_tls=False)
            if result:
                service = _parse_http(port, result, timeout, os_hint)
    elif port in HTTP_PROBE_PORTS:
        result = _http_probe(ip, port, timeout, use_tls=False)
        if result:
            service = _parse_http(port, result, timeout, os_hint)

    if service is None and port == 445:
        raw = _send_probe(ip, port, _smb2_negotiate_packet(), timeout)
        service = _parse_smb(port, raw, os_hint)
    elif service is None and port == 3389:
        # TPKT + X.224 Connection Request + RDP_NEG_REQ (TLS | CredSSP requested)
        raw = _send_probe(ip, port, bytes.fromhex("030000130ee000000000000100080003000000"), timeout)
        service = _parse_rdp(port, raw, os_hint)
    elif service is None and port == 3306:
        raw = _banner_probe(ip, port, timeout)
        service = _parse_mysql(port, raw, os_hint) if raw else _port_fallback(port, os_hint)

    if service is None:
        raw = _banner_probe(ip, port, timeout)
        text = raw.decode("utf-8", errors="replace").strip()
        upper = text.upper()
        if text.startswith("SSH-"):
            service = _parse_ssh(port, text, os_hint)
        elif upper.startswith("HTTP/"):
            # Some servers answer with a response only after a request; handled below.
            service = None
        elif port in {21} and text.startswith("220"):
            service = _parse_ftp(port, text, os_hint)
        elif port in {25, 465, 587} and text.startswith("220"):
            service = _parse_smtp(port, text, os_hint)
        elif text.startswith("220") and ("ftp" in text.lower()):
            service = _parse_ftp(port, text, os_hint)
        elif text.startswith("220") and ("smtp" in text.lower() or "mail" in text.lower() or "postfix" in text.lower() or "exim" in text.lower()):
            service = _parse_smtp(port, text, os_hint)

    if service is None and port not in {21, 22, 23, 25, 445, 3389, 465, 587, 3306}:
        # Unknown or non-standard ports: a single HTTP GET is the highest-yield
        # fallback and also catches development servers on ephemeral ports.
        result = _http_probe(ip, port, timeout, use_tls=False)
        if result:
            service = _parse_http(port, result, timeout, os_hint)
        else:
            result = _http_probe(ip, port, timeout, use_tls=True)
            if result:
                service = _parse_http(port, result, timeout, os_hint)

    if service is None:
        service = _port_fallback(port, os_hint)

    build_service_cpes(service, os_hint)
    return service


def infer_os_hint(services: list[dict[str, Any]]) -> str | None:
    """Return a conservative host-level OS hint inferred from banner evidence."""
    hints: list[str] = []
    for service in services:
        extra = service.get("extra") or {}
        hint = extra.get("os_hint") or extra.get("banner_os")
        if hint and hint not in hints:
            hints.append(str(hint))
        if service.get("platform") == "windows" and "Windows" not in hints and service.get("product") in {"Microsoft IIS", "Microsoft SMB", "Microsoft RDP", "Microsoft HTTPAPI (http.sys)"}:
            hints.append("Windows")
    if not hints:
        return None
    # Prefer the most specific (longest) hint, e.g. "Ubuntu 20.04" over "Ubuntu".
    return max(hints, key=len)
