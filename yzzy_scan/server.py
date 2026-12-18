"""Servidor local do dashboard (``yzzy serve``), apenas stdlib.

Rotas::

    GET /                    dashboard.html (single-file, sem CDN)
    GET /api/runs            lista de runs (meta.json), mais recente primeiro
    GET /api/runs/<run_id>   {meta, ports, urls, findings}

Por padrão escuta somente em 127.0.0.1, valida o cabeçalho Host (anti DNS
rebinding) e envia CSP restritiva com nonce por requisição.
"""

from __future__ import annotations

import ipaddress
import json
import secrets
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Optional, Union
from urllib.parse import unquote, urlsplit

from .store import RunNotFoundError, RunStore

DASHBOARD_PATH = Path(__file__).with_name("dashboard.html")
NONCE_PLACEHOLDER = "__YZZY_NONCE__"
LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}


def _is_loopback(host: str) -> bool:
    if host in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class YzzyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler, store: RunStore, html: str, quiet: bool = True) -> None:
        super().__init__(address, handler)
        self.store = store
        self.html = html
        self.quiet = quiet
        self.check_host = _is_loopback(str(address[0]))


class DashboardHandler(BaseHTTPRequestHandler):
    server: YzzyServer  # type: ignore[assignment]
    server_version = "yzzy-scan"
    sys_version = ""

    # ------------------------------------------------------------ helpers
    def _security_headers(self, nonce: Optional[str] = None) -> None:
        script = f"'nonce-{nonce}'" if nonce else "'none'"
        self.send_header(
            "Content-Security-Policy",
            f"default-src 'none'; script-src {script}; style-src {script}; img-src data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")

    def _send(self, status: int, body: bytes, content_type: str, nonce: Optional[str] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._security_headers(nonce)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _host_allowed(self) -> bool:
        if not self.server.check_host:
            return True
        header = self.headers.get("Host", "")
        try:
            hostname = urlsplit("//" + header).hostname or ""
        except ValueError:
            return False
        return _is_loopback(hostname)

    # ------------------------------------------------------------- routes
    def do_GET(self) -> None:  # noqa: N802 (API do http.server)
        if not self._host_allowed():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "host não permitido"})
            return
        path = urlsplit(self.path).path
        store = self.server.store

        if path in ("/", "/index.html"):
            nonce = secrets.token_urlsafe(16)
            body = self.server.html.replace(NONCE_PLACEHOLDER, nonce).encode("utf-8")
            self._send(HTTPStatus.OK, body, "text/html; charset=utf-8", nonce=nonce)
        elif path == "/api/runs":
            self._send_json(HTTPStatus.OK, store.list_runs())
        elif path.startswith("/api/runs/"):
            run_id = unquote(path[len("/api/runs/"):])
            try:
                self._send_json(HTTPStatus.OK, store.load_run(run_id))
            except RunNotFoundError:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "run não encontrado"})
        elif path == "/favicon.ico":
            self._send(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "não encontrado"})

    do_HEAD = do_GET

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if not self.server.quiet:
            super().log_message(format, *args)


def make_server(
    runs_dir: Union[str, Path] = "runs",
    host: str = "127.0.0.1",
    port: int = 8787,
    quiet: bool = True,
) -> YzzyServer:
    html = DASHBOARD_PATH.read_text(encoding="utf-8")
    return YzzyServer((host, port), DashboardHandler, RunStore(runs_dir), html, quiet=quiet)


def serve(
    runs_dir: Union[str, Path] = "runs",
    host: str = "127.0.0.1",
    port: int = 8787,
    open_browser: bool = False,
    log: Optional[Callable[[str], None]] = None,
) -> None:
    log = log or print
    if not _is_loopback(host):
        log(f"AVISO: escutando em {host} (não-loopback) — o dashboard ficará acessível na rede.")
    httpd = make_server(runs_dir, host, port, quiet=False)
    real_port = httpd.server_address[1]
    shown = f"[{host}]" if ":" in host else host
    url = f"http://{shown}:{real_port}/"
    runs = len(httpd.store.list_runs())
    log(f"dashboard em {url}  ({runs} run(s) em '{runs_dir}')  — Ctrl+C para parar")
    if open_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("encerrando servidor")
    finally:
        httpd.server_close()
