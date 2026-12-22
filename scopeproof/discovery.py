"""TCP connect port discovery with curated presets and bounded concurrency."""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Iterable

from .constants import PORT_PRESETS
from .targets import ValidationError


def parse_ports(spec: str | Iterable[int] | None) -> list[int]:
    """Parse ``top100``, ``top1000``, ``all``, ``web``, ``22,80,443``, or ``8000-8100``."""
    if spec is None:
        return list(PORT_PRESETS["top100"])
    if not isinstance(spec, str):
        ports = [int(p) for p in spec]
        for port in ports:
            if not 1 <= port <= 65535:
                raise ValidationError(f"Port {port} is outside 1-65535.")
        return sorted(set(ports))

    text = spec.strip().lower()
    if not text:
        return list(PORT_PRESETS["top100"])
    if text in PORT_PRESETS:
        return list(PORT_PRESETS[text])
    if text in {"top20", "top-100", "top-1000"}:
        alias = text.replace("-", "")
        if alias in PORT_PRESETS:
            return list(PORT_PRESETS[alias])

    ports: set[int] = set()
    for token in text.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            pieces = token.split("-", 1)
            try:
                start, end = int(pieces[0]), int(pieces[1])
            except ValueError as exc:
                raise ValidationError(f"Invalid port range '{token}'. Use e.g. 8000-8100.") from exc
            if not (1 <= start <= end <= 65535):
                raise ValidationError(f"Invalid port range '{token}' (must be within 1-65535).")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(token)
            except ValueError as exc:
                raise ValidationError(f"Invalid port '{token}'. Use a preset, a number, a range, or a comma list.") from exc
            if not 1 <= port <= 65535:
                raise ValidationError(f"Port {port} is outside 1-65535.")
            ports.add(port)
    if not ports:
        raise ValidationError("No ports were selected.")
    return sorted(ports)


def _check_port(ip: str, port: int, timeout: float) -> int | None:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        return port if sock.connect_ex((ip, port)) == 0 else None
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def discover_ports(ip: str, ports: Iterable[int], timeout: float = 1.5, workers: int = 200) -> list[int]:
    """TCP connect scan. Returns sorted open ports."""
    port_list = list(dict.fromkeys(int(p) for p in ports))
    if not port_list:
        return []
    worker_count = max(1, min(int(workers), len(port_list), 512))
    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="sp-scan") as pool:
        futures = [pool.submit(_check_port, ip, port, timeout) for port in port_list]
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                open_ports.append(result)
    return sorted(open_ports)
