"""Local HTTP server and JSON API for the ScopeProof GUI.

Routes:
    GET  /                    single-page GUI
    GET  /static/styles.css   stylesheet
    GET  /static/app.js       frontend application
    GET  /api/health          liveness + version
    GET  /api/scenarios       demo scenario cards
    GET  /api/demo            ?scenario=nemesiis|linux_web (&exploit=0 to skip simulated proof)
    POST /api/scan            JSON body: target, ports, os_hint, offline, authorized, timeout, workers

The GUI intentionally exposes discovery and correlation only. Proof-of-execution is
CLI-only, requires an explicit CVE, and is gated by the module's check() routine.
"""

from __future__ import annotations

import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from ..catalog import CatalogError, load_offline_catalog
from ..constants import TOOL_NAME, VERSION
from ..pipeline import run_demo, run_scan
from ..scenarios import scenario_list
from ..targets import ScopeProofError

GUI_DIR = Path(__file__).resolve().parent
STATIC_FILES = {
    "/static/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
}
MAX_BODY_BYTES = 64 * 1024


class ScopeProofHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], quiet: bool = False):
        self.quiet = quiet
        super().__init__(address, handler)


class ScopeProofHandler(BaseHTTPRequestHandler):
    server_version = f"ScopeProof/{VERSION}"
    protocol_version = "HTTP/1.1"

    # -- helpers ---------------------------------------------------------
    def _send(self, status: int, body: bytes, content_type: str, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def _json(self, status: int, payload: Any) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"error": message})

    def _serve_file(self, name: str, content_type: str) -> None:
        path = GUI_DIR / name
        try:
            body = path.read_bytes()
        except OSError:
            self._error(404, "Asset not found.")
            return
        self._send(200, body, content_type)

    # -- GET -------------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        if path in {"/", "/index.html"}:
            self._serve_file("index.html", "text/html; charset=utf-8")
            return
        if path in STATIC_FILES:
            name, content_type = STATIC_FILES[path]
            self._serve_file(name, content_type)
            return
        if path == "/favicon.ico":
            self._send(204, b"", "image/x-icon")
            return
        if path == "/api/health":
            self._json(200, {"status": "ok", "tool": TOOL_NAME, "version": VERSION})
            return
        if path == "/api/scenarios":
            self._json(200, {"scenarios": scenario_list()})
            return
        if path == "/api/demo":
            query = parse_qs(parsed.query)
            scenario = (query.get("scenario") or ["nemesiis"])[0]
            exploit_flag = (query.get("exploit") or ["1"])[0].lower() not in {"0", "false", "no"}
            try:
                report = run_demo(scenario=scenario, exploit=exploit_flag)
            except CatalogError as exc:
                self._error(404, str(exc))
                return
            except Exception as exc:  # pragma: no cover - defensive API boundary
                self._error(500, f"Demo failed: {exc}")
                return
            self._json(200, report)
            return
        if path == "/api/sources":
            try:
                catalog = load_offline_catalog()
                self._json(200, {"sources": catalog.sources, "counts": catalog.counts()})
            except Exception as exc:  # pragma: no cover
                self._error(500, str(exc))
            return
        self._error(404, "Not found.")

    # -- POST ------------------------------------------------------------
    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/api/scan":
            self._error(404, "Not found.")
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            self._error(400, "Invalid Content-Length.")
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._error(400, "Request body is missing or too large.")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._error(400, "Request body must be valid JSON.")
            return
        if not isinstance(payload, dict):
            self._error(400, "Request body must be a JSON object.")
            return
        if payload.get("exploit") or payload.get("exploit_cve"):
            self._error(400, "Proof-of-execution is CLI-only. The GUI runs discovery, fingerprinting, and correlation.")
            return
        if not payload.get("authorized"):
            self._error(400, "Authorization attestation is required before a live scan.")
            return
        target = str(payload.get("target") or "").strip()
        if not target:
            self._error(400, "Enter a single hostname or IP address.")
            return
        try:
            timeout = float(payload.get("timeout") or 1.5)
            workers = int(payload.get("workers") or 200)
        except (TypeError, ValueError):
            self._error(400, "timeout and workers must be numeric.")
            return
        try:
            report = run_scan(
                target=target,
                ports=str(payload.get("ports") or "top100"),
                os_hint=(str(payload.get("os_hint")).strip() if payload.get("os_hint") else None),
                offline=bool(payload.get("offline", False)),
                authorized=True,
                timeout=max(0.2, min(10.0, timeout)),
                workers=max(1, min(500, workers)),
                exploit=False,
            )
        except ScopeProofError as exc:
            self._error(400, str(exc))
            return
        except Exception as exc:  # pragma: no cover - defensive API boundary
            self._error(500, f"Scan failed: {exc}")
            return
        self._json(200, report)

    def log_message(self, fmt: str, *args: Any) -> None:
        if getattr(self.server, "quiet", False):
            return
        super().log_message(fmt, *args)


def make_server(host: str = "127.0.0.1", port: int = 8765, quiet: bool = True) -> ScopeProofHTTPServer:
    return ScopeProofHTTPServer((host, int(port)), ScopeProofHandler, quiet=quiet)


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = False, quiet: bool = False) -> None:
    """Start the GUI server and block until interrupted."""
    httpd = make_server(host, port, quiet=quiet)
    actual_host, actual_port = httpd.server_address[0], httpd.server_address[1]
    display_host = "127.0.0.1" if actual_host in {"0.0.0.0", "::"} else actual_host
    url = f"http://{display_host}:{actual_port}/"
    print(f"{TOOL_NAME} v{VERSION} GUI running at {url}")
    print("Press Ctrl+C to stop. Proof-of-execution is CLI-only and check-gated.")
    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping ScopeProof GUI…")
    finally:
        httpd.shutdown()
        httpd.server_close()
