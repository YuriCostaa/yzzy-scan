"""CLI ``yzzy``: scan | serve | load."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional, Sequence, TextIO

from . import __version__
from .runner import (
    DEFAULT_CONCURRENCY,
    DEFAULT_DEPTH,
    DEFAULT_PORTS,
    DEFAULT_RATE_LIMIT,
    DEFAULT_TIMEOUT,
    AuthorizationError,
    ConfigError,
    MissingBinaryError,
    ScanConfig,
    YzzyError,
    run_scan,
)
from .scope import ScopeError
from .store import SEVERITIES, RunStore

BANNER_LINES = [
    r"__     __  ______  ______ __     __",
    r"\ \   / / |___  / |___  / \ \   / /",
    r" \ \_/ /     / /     / /   \ \_/ / ",
    r"  \   /     / /     / /     \   /  ",
    r"   | |     / /__   / /__     | |   ",
    r"   |_|    /_____| /_____|    |_|   ",
]
# gradiente verde neon -> ciano (paleta 256 cores)
GRADIENT = ["38;5;46", "38;5;47", "38;5;48", "38;5;49", "38;5;50", "38;5;51"]
GREEN, CYAN, DIM, BOLD = "38;5;48", "38;5;51", "2", "1"
RED, ORANGE, YELLOW, GREY = "38;5;197", "38;5;208", "38;5;220", "38;5;245"
SEV_COLORS = {"critical": RED, "high": ORANGE, "medium": YELLOW, "low": CYAN, "info": GREY, "unknown": DIM}


def _enable_windows_vt() -> bool:
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        return True
    except Exception:  # pragma: no cover - depende do console
        return False


def supports_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not hasattr(stream, "isatty") or not stream.isatty():
        return False
    if os.name == "nt":
        return _enable_windows_vt()
    return True


class UI:
    def __init__(self, color: Optional[bool] = None) -> None:
        self.color = supports_color(sys.stdout) if color is None else color

    def c(self, text: str, code: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.color else text

    def banner(self) -> None:
        for line, code in zip(BANNER_LINES, GRADIENT):
            print(self.c(line, f"{BOLD};{code}"))
        print(self.c(f"  yzzy-scan v{__version__}", CYAN) + self.c("  // recon defensivo: naabu -> katana -> nuclei", DIM))
        print(self.c("  use somente em alvos próprios ou com autorização escrita", DIM))
        print()

    def info(self, msg: str) -> None:
        print(f"{self.c('[*]', GREEN)} {msg}")

    def ok(self, msg: str) -> None:
        print(f"{self.c('[+]', BOLD + ';' + GREEN)} {msg}")

    def warn(self, msg: str) -> None:
        print(f"{self.c('[!]', YELLOW)} {msg}")

    def error(self, msg: str) -> None:
        print(f"{self.c('[x]', RED)} {msg}", file=sys.stderr)

    def abort(self, msg: str) -> None:
        print(f"{self.c('[ABORTADO]', BOLD + ';' + RED)} {msg}", file=sys.stderr)


# ----------------------------------------------------------------- commands
def cmd_scan(args: argparse.Namespace, ui: UI) -> int:
    cfg = ScanConfig(
        target=args.target,
        rate_limit=args.rate,
        concurrency=args.concurrency,
        ports=args.ports,
        timeout=args.timeout,
        depth=args.depth,
        severity=args.severity,
        demo=args.demo,
    )
    store = RunStore(args.runs_dir)
    try:
        run_dir = run_scan(cfg, scope_path=args.scope, authorized=args.authorized, store=store, log=ui.info)
    except (AuthorizationError, ScopeError) as exc:
        ui.abort(str(exc))
        return 2
    except ConfigError as exc:
        ui.error(str(exc))
        return 2
    except MissingBinaryError as exc:
        ui.error(str(exc))
        return 3
    except YzzyError as exc:
        ui.error(str(exc))
        return 1

    meta = store.read_meta(run_dir.name)
    counts, sev = meta.get("counts", {}), meta.get("severity", {})
    ui.ok(f"run {meta['run_id']} salvo em {run_dir}")
    print(f"    alvo {meta['target']}  |  portas {counts.get('ports', 0)}  |  "
          f"urls {counts.get('urls', 0)}  |  findings {counts.get('findings', 0)}")
    print("    " + "  ".join(ui.c(f"{s} {sev.get(s, 0)}", SEV_COLORS[s]) for s in SEVERITIES if s != "unknown"))
    for warning in meta.get("warnings", []):
        ui.warn(warning)
    if cfg.rate_limit > 50:
        ui.warn(f"rate-limit alto ({cfg.rate_limit}/s): confirme que o alvo suporta essa carga")
    ui.info(f"dashboard: {ui.c('yzzy serve', CYAN)}   |   DuckDB: {ui.c('yzzy load', CYAN)}")
    return 0


def cmd_serve(args: argparse.Namespace, ui: UI) -> int:
    from .server import serve

    try:
        serve(runs_dir=args.runs_dir, host=args.host, port=args.port, open_browser=args.open, log=ui.info)
    except OSError as exc:
        ui.error(f"não foi possível iniciar o servidor em {args.host}:{args.port}: {exc}")
        return 1
    return 0


def cmd_load(args: argparse.Namespace, ui: UI) -> int:
    from .dlt_load import DltNotInstalledError, load_runs

    try:
        result = load_runs(runs_dir=args.runs_dir, db_path=args.db, run_ids=args.run or None)
    except DltNotInstalledError as exc:
        ui.error(str(exc))
        return 4
    except (ValueError, KeyError) as exc:
        ui.error(str(exc))
        return 1
    ui.ok(f"{len(result['run_ids'])} run(s) carregado(s) em {result['db']} (dataset '{result['dataset']}')")
    for table, n in result["counts"].items():
        print(f"    {table:<9} {n} linha(s)")
    ui.info(f"consulte: duckdb {args.db} \"select severity, count(*) from {result['dataset']}.findings group by 1\"")
    return 0


# ------------------------------------------------------------------- parser
def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"inteiro inválido: {value!r}") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("deve ser >= 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="yzzy",
        description="yzzy-scan: recon defensivo (naabu -> katana -> nuclei) com dashboard local. "
        "Use somente em alvos próprios ou com autorização escrita.",
    )
    parser.add_argument("--version", action="version", version=f"yzzy-scan {__version__}")
    parser.add_argument("-q", "--no-banner", action="store_true", help="não exibe o logo")
    parser.add_argument("--no-color", action="store_true", help="desativa cores ANSI")
    sub = parser.add_subparsers(dest="command", metavar="<comando>")

    scan = sub.add_parser("scan", help="executa o pipeline contra um alvo autorizado")
    scan.add_argument("target", help="domínio, IP, CIDR ou URL (precisa estar no escopo)")
    scan.add_argument("--authorized", action="store_true",
                      help="declara que você é dono do alvo ou tem autorização ESCRITA (obrigatório)")
    scan.add_argument("--scope", default="scope.txt", help="arquivo de escopo (padrão: scope.txt)")
    scan.add_argument("--demo", action="store_true", help="gera dados de exemplo sem acessar a rede")
    scan.add_argument("--runs-dir", default="runs", help="diretório dos runs (padrão: runs)")
    scan.add_argument("--rate", type=_positive_int, default=DEFAULT_RATE_LIMIT,
                      help=f"requisições/pacotes por segundo (padrão: {DEFAULT_RATE_LIMIT})")
    scan.add_argument("--concurrency", type=_positive_int, default=DEFAULT_CONCURRENCY,
                      help=f"concorrência das ferramentas (padrão: {DEFAULT_CONCURRENCY})")
    scan.add_argument("--ports", default=DEFAULT_PORTS,
                      help=f"top-100, top-1000 ou lista 80,443,8000-8100 (padrão: {DEFAULT_PORTS})")
    scan.add_argument("--timeout", type=_positive_int, default=DEFAULT_TIMEOUT,
                      help=f"timeout por etapa em segundos (padrão: {DEFAULT_TIMEOUT})")
    scan.add_argument("--depth", type=_positive_int, default=DEFAULT_DEPTH,
                      help=f"profundidade do crawl do katana (padrão: {DEFAULT_DEPTH})")
    scan.add_argument("--severity", default=None, help="filtra severidades do nuclei, ex.: medium,high,critical")
    scan.set_defaults(func=cmd_scan)

    serve = sub.add_parser("serve", help="sobe o dashboard local em http://127.0.0.1")
    serve.add_argument("--port", type=int, default=8787, help="porta (padrão: 8787)")
    serve.add_argument("--host", default="127.0.0.1", help=argparse.SUPPRESS)
    serve.add_argument("--runs-dir", default="runs", help="diretório dos runs (padrão: runs)")
    serve.add_argument("--open", action="store_true", help="abre o navegador automaticamente")
    serve.set_defaults(func=cmd_serve)

    load = sub.add_parser("load", help="carrega os runs no DuckDB via dlt (opcional)")
    load.add_argument("--runs-dir", default="runs", help="diretório dos runs (padrão: runs)")
    load.add_argument("--db", default="yzzy.duckdb", help="arquivo DuckDB (padrão: yzzy.duckdb)")
    load.add_argument("--run", action="append", metavar="RUN_ID", help="carrega só este run (repetível)")
    load.set_defaults(func=cmd_load)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    ui = UI(color=False if args.no_color else None)
    if not args.no_banner:
        ui.banner()
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args, ui))


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
