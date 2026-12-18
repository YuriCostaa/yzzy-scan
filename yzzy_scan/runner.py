"""Pipeline de reconhecimento defensivo: naabu -> katana -> nuclei.

Cada etapa roda via ``subprocess`` (sem shell) com saída JSONL e timeout.
Salvaguardas:

* o alvo precisa estar no escopo (``scope.txt``) **e** ``--authorized`` ser passado;
* rate-limit padrão baixo (10 req/s) e concorrência baixa;
* nuclei exclui as tags ``dos,fuzz,intrusive`` (e brute force/default-login)
  e roda sem interactsh (sem callbacks OOB para terceiros);
* resultados do crawler/nuclei fora do escopo são descartados.

``--demo`` gera dados sintéticos realistas sem nenhum acesso à rede.
"""

from __future__ import annotations

import ipaddress
import itertools
import os
import random
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from . import __version__
from .scope import Scope, ScopeError, load_scope, normalize_target
from .store import SEVERITIES, RunStore, utc_now_iso

Logger = Callable[[str], None]
Record = Dict[str, Any]

DEFAULT_RATE_LIMIT = 10
DEFAULT_CONCURRENCY = 5
DEFAULT_TIMEOUT = 900  # segundos por etapa
DEFAULT_DEPTH = 2
DEFAULT_PORTS = "top-100"
MAX_RATE_LIMIT = 1000
MAX_NUCLEI_TARGETS = 300
DEFAULT_EXCLUDE_TAGS: Tuple[str, ...] = (
    "dos",
    "fuzz",
    "intrusive",
    "bruteforce",
    "brute-force",
    "default-login",
)

TOOLS: Dict[str, Dict[str, str]] = {
    "naabu": {
        "go": "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "releases": "https://github.com/projectdiscovery/naabu/releases",
        "note": "requer libpcap (Debian/Ubuntu: apt install libpcap-dev; Windows: Npcap)",
    },
    "katana": {
        "go": "go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "releases": "https://github.com/projectdiscovery/katana/releases",
        "note": "",
    },
    "nuclei": {
        "go": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "releases": "https://github.com/projectdiscovery/nuclei/releases",
        "note": "baixe os templates antes do 1º scan: nuclei -update-templates",
    },
}

HTTPS_PORTS = {443, 4443, 8443, 9443}
HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9200}
SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http",
    110: "pop3", 143: "imap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2375: "docker",
    3000: "http-dev", 3306: "mysql", 3389: "rdp", 4443: "https-alt", 5000: "http-alt",
    5432: "postgresql", 5672: "amqp", 5900: "vnc", 6379: "redis", 8000: "http-alt",
    8008: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
    8888: "http-alt", 9000: "http-alt", 9200: "elasticsearch", 9443: "https-alt",
    11211: "memcached", 27017: "mongodb",
}

_PORTS_RE = re.compile(r"top-(100|1000)|[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*")
_SEVERITY_RE = re.compile(r"(critical|high|medium|low|info|unknown)(,(critical|high|medium|low|info|unknown))*")


# ---------------------------------------------------------------- exceptions
class YzzyError(Exception):
    """Erro base do yzzy-scan."""


class AuthorizationError(YzzyError):
    """Scan recusado: falta autorização explícita ou alvo fora do escopo."""


class MissingBinaryError(YzzyError):
    """Um ou mais binários do projectdiscovery não foram encontrados."""

    def __init__(self, missing: Sequence[str]) -> None:
        self.missing = list(missing)
        super().__init__(install_help(self.missing))


class ConfigError(YzzyError):
    """Parâmetro de scan inválido."""


# ------------------------------------------------------------------- config
@dataclass
class ScanConfig:
    target: str
    rate_limit: int = DEFAULT_RATE_LIMIT
    concurrency: int = DEFAULT_CONCURRENCY
    ports: str = DEFAULT_PORTS
    timeout: int = DEFAULT_TIMEOUT
    depth: int = DEFAULT_DEPTH
    severity: Optional[str] = None
    exclude_tags: Tuple[str, ...] = DEFAULT_EXCLUDE_TAGS
    demo: bool = False

    def validate(self) -> None:
        if not 1 <= int(self.rate_limit) <= MAX_RATE_LIMIT:
            raise ConfigError(f"--rate deve estar entre 1 e {MAX_RATE_LIMIT}")
        if not 1 <= int(self.concurrency) <= 50:
            raise ConfigError("--concurrency deve estar entre 1 e 50")
        if int(self.timeout) < 10:
            raise ConfigError("--timeout deve ser >= 10 segundos")
        if not 1 <= int(self.depth) <= 5:
            raise ConfigError("--depth deve estar entre 1 e 5")
        if not _PORTS_RE.fullmatch(self.ports or ""):
            raise ConfigError("--ports aceita top-100, top-1000 ou lista como 80,443,8000-8100")
        if self.severity and not _SEVERITY_RE.fullmatch(self.severity):
            raise ConfigError("--severity aceita: critical,high,medium,low,info,unknown")
        missing = {"dos", "fuzz", "intrusive"} - {t.lower() for t in self.exclude_tags}
        if missing:
            raise ConfigError(f"tags obrigatoriamente excluídas ausentes: {sorted(missing)}")

    def as_meta(self) -> Record:
        return {
            "rate_limit": self.rate_limit,
            "concurrency": self.concurrency,
            "ports": self.ports,
            "timeout": self.timeout,
            "depth": self.depth,
            "severity": self.severity,
            "exclude_tags": list(self.exclude_tags),
        }


# ------------------------------------------------------------ authorization
MSG_NOT_AUTHORIZED = (
    "scan recusado: falta a flag --authorized.\n"
    "Passe --authorized somente se você é dono do alvo ou possui autorização ESCRITA "
    "para testá-lo. Uso não autorizado pode ser crime."
)


def authorize(target: str, scope_path: Union[str, Path], authorized: bool) -> Tuple[str, Scope]:
    """Valida autorização + escopo. Devolve (alvo normalizado, escopo).

    Lança :class:`AuthorizationError` com mensagem clara em qualquer falha.
    """
    if not authorized:
        raise AuthorizationError(MSG_NOT_AUTHORIZED)

    path = Path(scope_path)
    if not path.is_file():
        raise AuthorizationError(
            f"scan recusado: arquivo de escopo '{path}' não encontrado.\n"
            "Copie scope.example.txt para scope.txt e liste apenas alvos autorizados."
        )
    try:
        scope = load_scope(path)
    except ScopeError as exc:
        raise AuthorizationError(f"scan recusado: {exc}") from exc
    if scope.is_empty:
        raise AuthorizationError(f"scan recusado: o escopo '{path}' está vazio.")

    try:
        normalized = normalize_target(target)
    except ScopeError as exc:
        raise AuthorizationError(f"scan recusado: {exc}") from exc

    if not scope.contains(normalized):
        raise AuthorizationError(
            f"scan recusado: o alvo '{normalized}' está fora do escopo autorizado ('{path}').\n"
            "Adicione-o ao escopo SOMENTE se você tiver autorização escrita."
        )
    return normalized, scope


# ----------------------------------------------------------------- binaries
def resolve_binary(name: str) -> Optional[str]:
    """Caminho do binário: variável YZZY_<NOME>_BIN ou PATH."""
    override = os.environ.get(f"YZZY_{name.upper()}_BIN")
    if override:
        return override if Path(override).is_file() else None
    return shutil.which(name)


def missing_binaries(which: Optional[Callable[[str], Optional[str]]] = None) -> List[str]:
    which = which or resolve_binary
    return [name for name in TOOLS if not which(name)]


def install_help(missing: Sequence[str]) -> str:
    lines = [f"binário(s) ausente(s): {', '.join(missing)}", "", "Instale via Go (>= 1.21):"]
    for name in missing:
        lines.append(f"  {TOOLS[name]['go']}")
    lines += ["", "Ou baixe binários prontos nas releases:"]
    for name in missing:
        info = TOOLS[name]
        note = f"  ({info['note']})" if info["note"] else ""
        lines.append(f"  {name}: {info['releases']}{note}")
    lines += [
        "",
        "Garanta que $(go env GOPATH)/bin esteja no PATH, ou aponte o caminho com",
        "YZZY_NAABU_BIN / YZZY_KATANA_BIN / YZZY_NUCLEI_BIN.",
        "Para testar o dashboard sem rede: yzzy scan <alvo> --demo --authorized",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------- subprocess
@dataclass
class ToolResult:
    records: List[Record] = field(default_factory=list)
    returncode: Optional[int] = 0
    timed_out: bool = False
    duration_s: float = 0.0
    stderr: str = ""


Runner = Callable[[List[str], int], ToolResult]


def _to_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def parse_jsonl(text: str) -> Iterator[Record]:
    import json

    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            yield obj


def run_tool(cmd: List[str], timeout: int) -> ToolResult:
    """Executa um binário (sem shell) e coleta a saída JSONL."""
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        stdout, stderr, code, timed_out = proc.stdout, proc.stderr, proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        stdout, stderr, code, timed_out = _to_text(exc.stdout), _to_text(exc.stderr), None, True
    except OSError as exc:
        raise YzzyError(f"falha ao executar {cmd[0]}: {exc}") from exc
    return ToolResult(
        records=list(parse_jsonl(stdout)),
        returncode=code,
        timed_out=timed_out,
        duration_s=round(time.monotonic() - start, 2),
        stderr=_to_text(stderr)[-2000:],
    )


# ------------------------------------------------------------ normalizers
def _now_iso() -> str:
    return utc_now_iso()


def _as_list(value: Any) -> List[str]:
    if value is None or value == "":
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if v is not None and str(v) != ""]
    return [str(value)]


def normalize_port(rec: Record) -> Optional[Record]:
    """Normaliza uma linha JSON do naabu (formatos antigo e novo)."""
    raw_port = rec.get("port")
    protocol = rec.get("protocol") or "tcp"
    if isinstance(raw_port, dict):  # naabu antigo: {"Port": 80, "Protocol": 0, ...}
        raw_port = raw_port.get("Port", raw_port.get("port"))
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        return None
    if not 0 < port < 65536:
        return None
    ip = str(rec.get("ip") or "")
    host = str(rec.get("host") or ip)
    if not host:
        return None
    return {
        "host": host,
        "ip": ip,
        "port": port,
        "protocol": str(protocol).lower() if isinstance(protocol, str) else "tcp",
        "service": SERVICES.get(port, "unknown"),
        "timestamp": str(rec.get("timestamp") or _now_iso()),
    }


def normalize_url(rec: Record) -> Optional[Record]:
    """Normaliza uma linha JSONL do katana."""
    req = rec.get("request") if isinstance(rec.get("request"), dict) else {}
    resp = rec.get("response") if isinstance(rec.get("response"), dict) else {}
    url = req.get("endpoint") or rec.get("endpoint") or rec.get("url")
    if not url or not str(url).lower().startswith(("http://", "https://")):
        return None
    headers = resp.get("headers") if isinstance(resp.get("headers"), dict) else {}
    content_type = (
        headers.get("content_type") or headers.get("Content-Type") or headers.get("content-type") or ""
    )
    status = resp.get("status_code", rec.get("status_code"))
    try:
        status = int(status) if status not in (None, "") else None
    except (TypeError, ValueError):
        status = None
    length = resp.get("content_length", rec.get("content_length"))
    return {
        "url": str(url),
        "method": str(req.get("method") or rec.get("method") or "GET").upper(),
        "status_code": status,
        "content_type": str(content_type).split(";")[0].strip(),
        "content_length": length if isinstance(length, int) else None,
        "source": str(req.get("source") or rec.get("source") or ""),
        "tag": str(req.get("tag") or rec.get("tag") or ""),
        "timestamp": str(rec.get("timestamp") or _now_iso()),
    }


def normalize_finding(rec: Record) -> Optional[Record]:
    """Normaliza uma linha JSONL do nuclei."""
    info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
    template_id = str(rec.get("template-id") or rec.get("templateID") or rec.get("template_id") or "")
    if not template_id:
        return None
    severity = str(info.get("severity") or rec.get("severity") or "unknown").lower()
    if severity not in SEVERITIES:
        severity = "unknown"
    classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
    host = str(rec.get("host") or "")
    return {
        "template_id": template_id,
        "name": str(info.get("name") or template_id),
        "severity": severity,
        "type": str(rec.get("type") or ""),
        "host": host,
        "matched_at": str(rec.get("matched-at") or rec.get("matched") or host),
        "matcher_name": str(rec.get("matcher-name") or ""),
        "description": str(info.get("description") or "").strip(),
        "tags": _as_list(info.get("tags")),
        "reference": _as_list(info.get("reference")),
        "cve": _as_list(classification.get("cve-id")),
        "extracted_results": _as_list(rec.get("extracted-results")),
        "timestamp": str(rec.get("timestamp") or _now_iso()),
    }


def _url_host(host: str) -> str:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    return f"[{ip}]" if ip.version == 6 else str(ip)


def web_url(host: str, port: int) -> Optional[str]:
    """URL base para uma porta web conhecida (ou None)."""
    if port in HTTPS_PORTS:
        scheme = "https"
    elif port in HTTP_PORTS:
        scheme = "http"
    else:
        return None
    default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return f"{scheme}://{_url_host(host)}" + ("" if default else f":{port}")


def _in_scope(value: str, scope: Scope) -> bool:
    try:
        return scope.contains(normalize_target(value))
    except ScopeError:
        return False


def _unique(items: Iterable[str]) -> List[str]:
    seen, out = set(), []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ------------------------------------------------------------------ pipeline
def _port_args(ports: str) -> List[str]:
    if ports.startswith("top-"):
        return ["-top-ports", ports[4:]]
    return ["-p", ports]


def _note_stage(name: str, res: ToolResult, timeout: int, stages: Record, warnings: List[str]) -> None:
    stages[name] = {
        "returncode": res.returncode,
        "timed_out": res.timed_out,
        "duration_s": res.duration_s,
        "records": len(res.records),
    }
    if res.timed_out:
        warnings.append(f"{name}: timeout após {timeout}s (resultados parciais mantidos)")
    elif res.returncode not in (0, None):
        tail = " ".join(res.stderr.strip().splitlines()[-3:])[:300]
        warnings.append(f"{name}: saiu com código {res.returncode}" + (f": {tail}" if tail else ""))


def run_pipeline(
    cfg: ScanConfig,
    target: str,
    scope: Scope,
    bins: Dict[str, str],
    log: Logger,
    runner: Runner,
) -> Tuple[List[Record], List[Record], List[Record], List[str], Record]:
    """Executa naabu -> katana -> nuclei e devolve (ports, urls, findings, warnings, stages)."""
    warnings: List[str] = []
    stages: Record = {}
    rate, conc = str(cfg.rate_limit), str(cfg.concurrency)

    with tempfile.TemporaryDirectory(prefix="yzzy-") as tmp:
        tmpdir = Path(tmp)

        # 1) naabu — portas abertas
        log(f"naabu: varrendo portas ({cfg.ports}) a {rate} pacotes/s ...")
        cmd = [bins["naabu"], "-host", target, "-json", "-silent", "-rate", rate, "-c", conc]
        cmd += _port_args(cfg.ports)
        res = runner(cmd, cfg.timeout)
        _note_stage("naabu", res, cfg.timeout, stages, warnings)
        ports: List[Record] = []
        seen_ports = set()
        for rec in res.records:
            port = normalize_port(rec)
            if not port:
                continue
            if not (_in_scope(port["host"], scope) or (port["ip"] and _in_scope(port["ip"], scope))):
                continue
            key = (port["host"], port["port"], port["protocol"])
            if key not in seen_ports:
                seen_ports.add(key)
                ports.append(port)
        log(f"naabu: {len(ports)} porta(s) aberta(s)")

        # 2) katana — crawl das portas web (restrito ao FQDN)
        seeds = _unique(web_url(p["host"], p["port"]) for p in ports)  # type: ignore[misc]
        seeds = [s for s in seeds if _in_scope(s, scope)]
        urls: List[Record] = []
        seen_urls = set()

        def add_url(rec: Record) -> None:
            key = (rec["method"], rec["url"])
            if key not in seen_urls:
                seen_urls.add(key)
                urls.append(rec)

        if seeds:
            for seed in seeds:
                add_url({"url": seed, "method": "GET", "status_code": None, "content_type": "",
                         "content_length": None, "source": "seed", "tag": "seed", "timestamp": _now_iso()})
            seed_file = tmpdir / "seeds.txt"
            seed_file.write_text("\n".join(seeds) + "\n", encoding="utf-8")
            log(f"katana: crawl de {len(seeds)} URL(s) base, profundidade {cfg.depth} ...")
            cmd = [bins["katana"], "-list", str(seed_file), "-jsonl", "-silent", "-nc",
                   "-d", str(cfg.depth), "-rl", rate, "-c", conc, "-fs", "fqdn", "-timeout", "10"]
            res = runner(cmd, cfg.timeout)
            _note_stage("katana", res, cfg.timeout, stages, warnings)
            dropped = 0
            for rec in res.records:
                url = normalize_url(rec)
                if not url:
                    continue
                if not _in_scope(url["url"], scope):
                    dropped += 1
                    continue
                add_url(url)
            if dropped:
                warnings.append(f"katana: {dropped} URL(s) fora do escopo descartada(s)")
            log(f"katana: {len(urls)} URL(s)")
        else:
            warnings.append("nenhuma porta web (http/https) encontrada; katana não executado")

        # 3) nuclei — templates não intrusivos
        url_targets = _unique(u["url"] for u in urls)
        if len(url_targets) > MAX_NUCLEI_TARGETS:
            warnings.append(f"nuclei: limitado a {MAX_NUCLEI_TARGETS} de {len(url_targets)} URLs")
            url_targets = url_targets[:MAX_NUCLEI_TARGETS]
        net_targets = [f"{_url_host(p['host'])}:{p['port']}" for p in ports if not web_url(p["host"], p["port"])]
        targets = _unique(url_targets + net_targets)
        findings: List[Record] = []
        if targets:
            target_file = tmpdir / "targets.txt"
            target_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
            log(f"nuclei: {len(targets)} alvo(s), excluindo tags {','.join(cfg.exclude_tags)} ...")
            cmd = [bins["nuclei"], "-l", str(target_file), "-jsonl", "-silent", "-nc", "-ni",
                   "-rl", rate, "-c", conc, "-etags", ",".join(cfg.exclude_tags), "-timeout", "10"]
            if cfg.severity:
                cmd += ["-severity", cfg.severity]
            res = runner(cmd, cfg.timeout)
            _note_stage("nuclei", res, cfg.timeout, stages, warnings)
            dropped = 0
            for rec in res.records:
                finding = normalize_finding(rec)
                if not finding:
                    continue
                if not (_in_scope(finding["matched_at"], scope) or _in_scope(finding["host"], scope)):
                    dropped += 1
                    continue
                findings.append(finding)
            if dropped:
                warnings.append(f"nuclei: {dropped} finding(s) fora do escopo descartado(s)")
            log(f"nuclei: {len(findings)} finding(s)")
        else:
            warnings.append("nenhum alvo para o nuclei")

    return ports, urls, findings, warnings, stages


# ---------------------------------------------------------------------- demo
DEMO_PATHS: Tuple[Tuple[str, str, int], ...] = (
    ("/login", "text/html", 200),
    ("/logout", "text/html", 302),
    ("/sobre", "text/html", 200),
    ("/contato", "text/html", 200),
    ("/blog", "text/html", 200),
    ("/blog/2026/12/lancamento-yzzy", "text/html", 200),
    ("/docs", "text/html", 301),
    ("/docs/api", "text/html", 200),
    ("/api/v1/health", "application/json", 200),
    ("/api/v1/status", "application/json", 200),
    ("/api/v1/users/me", "application/json", 401),
    ("/static/js/app.3f9a1c.js", "application/javascript", 200),
    ("/static/js/vendor.91be02.js", "application/javascript", 200),
    ("/static/css/main.8d2e4b.css", "text/css", 200),
    ("/assets/img/logo.svg", "image/svg+xml", 200),
    ("/robots.txt", "text/plain", 200),
    ("/sitemap.xml", "application/xml", 200),
    ("/.well-known/security.txt", "text/plain", 200),
    ("/admin/", "text/html", 403),
    ("/search?q=yzzy", "text/html", 200),
    ("/pagina-antiga", "text/html", 404),
    ("/actuator/health", "application/json", 200),
)
DEMO_EXTRA_PORTS = (21, 25, 3306, 5432, 6379, 8080, 8443, 9200)
DEMO_TAGS = ("a", "a", "a", "script", "link", "form", "img")


class _DemoClock:
    def __init__(self, start: datetime, rng: random.Random) -> None:
        self.t = start
        self.rng = rng

    def tick(self, lo: int = 1, hi: int = 4) -> str:
        self.t += timedelta(seconds=self.rng.randint(lo, hi))
        return self.t.isoformat().replace("+00:00", "Z")


def _demo_hosts(target: str, rng: random.Random) -> List[Tuple[str, str]]:
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return [(target, f"203.0.113.{rng.randint(10, 250)}")]
    if net.num_addresses == 1:
        addr = str(net.network_address)
        return [(addr, addr)]
    return [(str(h), str(h)) for h in itertools.islice(net.hosts(), 3)]


def generate_demo_data(
    target: str, now: Optional[datetime] = None
) -> Tuple[List[Record], List[Record], List[Record]]:
    """Gera (ports, urls, findings) sintéticos e determinísticos para ``target``.

    Não faz nenhum acesso à rede. IPs fictícios usam 203.0.113.0/24 (TEST-NET-3).
    """
    rng = random.Random(f"yzzy-demo:{target}")
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    clock = _DemoClock(now - timedelta(minutes=12), rng)

    ports: List[Record] = []
    for host, ip in _demo_hosts(target, rng):
        chosen = {22, 80, 443} | set(rng.sample(DEMO_EXTRA_PORTS, 3))
        for port in sorted(chosen):
            ports.append({"host": host, "ip": ip, "port": port, "protocol": "tcp",
                          "service": SERVICES.get(port, "unknown"), "timestamp": clock.tick()})

    urls: List[Record] = []
    seeds: List[Tuple[str, str, int]] = []
    for p in ports:
        base = web_url(p["host"], p["port"])
        if base:
            seeds.append((base, p["host"], p["port"]))
    for base, _host, port in seeds:
        urls.append({"url": base, "method": "GET", "status_code": 200, "content_type": "text/html",
                     "content_length": rng.randint(4000, 60000), "source": "seed", "tag": "seed",
                     "timestamp": clock.tick()})
        k = rng.randint(12, len(DEMO_PATHS)) if port == 443 else rng.randint(3, 7)
        for path, ctype, status in rng.sample(DEMO_PATHS, k):
            length = rng.randint(120, 900) if status in (301, 302, 401, 403, 404) else rng.randint(300, 85000)
            urls.append({"url": base + path, "method": "GET", "status_code": status, "content_type": ctype,
                         "content_length": length, "source": base + "/", "tag": rng.choice(DEMO_TAGS),
                         "timestamp": clock.tick()})

    findings = _demo_findings(ports, seeds, urls, rng, clock)
    return ports, urls, findings


def _finding(template_id: str, name: str, severity: str, ftype: str, host: str, matched: str,
             clock: _DemoClock, *, tags: Sequence[str] = (), matcher: str = "", desc: str = "",
             refs: Sequence[str] = (), cve: Sequence[str] = (), extracted: Sequence[str] = ()) -> Record:
    return {
        "template_id": template_id, "name": name, "severity": severity, "type": ftype,
        "host": host, "matched_at": matched, "matcher_name": matcher, "description": desc,
        "tags": list(tags), "reference": list(refs), "cve": list(cve),
        "extracted_results": list(extracted), "timestamp": clock.tick(2, 9),
    }


def _demo_findings(ports: List[Record], seeds: List[Tuple[str, str, int]], urls: List[Record],
                   rng: random.Random, clock: _DemoClock) -> List[Record]:
    out: List[Record] = []
    paths = {u["url"] for u in urls}
    first_https = next((s for s in seeds if s[0].startswith("https://")), seeds[0] if seeds else None)

    for base, host, port in seeds:
        for header in rng.sample(["strict-transport-security", "content-security-policy",
                                  "permissions-policy", "x-frame-options", "referrer-policy",
                                  "cross-origin-opener-policy", "x-content-type-options"], 3):
            out.append(_finding("http-missing-security-headers", "HTTP Missing Security Headers", "info",
                                "http", base, base, clock, tags=("misconfig", "headers", "generic"),
                                matcher=header,
                                desc="Cabeçalho de segurança HTTP ausente na resposta."))
        for tech in rng.sample(["nginx", "cloudflare", "express", "php", "bootstrap", "jquery", "react"], 2):
            out.append(_finding("tech-detect", "Wappalyzer Technology Detection", "info", "http", base, base,
                                clock, tags=("tech",), matcher=tech,
                                desc="Tecnologia identificada por assinatura."))
        if base.startswith("https://"):
            out.append(_finding("ssl-dns-names", "SSL DNS Names", "info", "ssl", f"{host}:{port}",
                                f"{host}:{port}", clock, tags=("ssl", "tls"),
                                extracted=(host, f"www.{host}"),
                                desc="Nomes DNS presentes no certificado TLS."))
            out.append(_finding("tls-version", "TLS Version - Detect", "info", "ssl", f"{host}:{port}",
                                f"{host}:{port}", clock, tags=("ssl", "tls"),
                                extracted=(rng.choice(["tls12", "tls13"]),),
                                desc="Versão de TLS negociada."))
        if base + "/robots.txt" in paths:
            out.append(_finding("robots-txt-endpoint", "robots.txt endpoint prober", "info", "http", base,
                                base + "/robots.txt", clock, tags=("misc", "generic")))
        if base + "/.well-known/security.txt" in paths:
            out.append(_finding("security-txt", "Security.txt File", "info", "http", base,
                                base + "/.well-known/security.txt", clock, tags=("misc", "generic"),
                                desc="Arquivo security.txt publicado (boa prática)."))

    if first_https:
        base, host, port = first_https
        out.append(_finding("weak-cipher-suites", "Weak Cipher Suites Detection", "low", "ssl",
                            f"{host}:{port}", f"{host}:{port}", clock, tags=("ssl", "tls", "misconfig"),
                            matcher="tls-1.2", extracted=("[tls12 TLS_RSA_WITH_AES_128_CBC_SHA]",),
                            desc="Suítes de cifra fracas aceitas pelo servidor.",
                            refs=("https://www.acunetix.com/vulnerabilities/web/tls-ssl-weak-cipher-suites/",)))
        out.append(_finding("cookies-without-secure", "Cookies without Secure attribute - Detect", "low",
                            "http", base, base + "/login", clock, tags=("misconfig", "http", "cookie"),
                            desc="Cookie de sessão emitido sem o atributo Secure."))
        out.append(_finding("git-config", "Git Configuration - Detect", "medium", "http", base,
                            base + "/.git/config", clock, tags=("config", "git", "exposure"),
                            desc="Arquivo .git/config acessível publicamente; pode expor código-fonte.",
                            refs=("https://owasp.org/www-project-web-security-testing-guide/",)))
        out.append(_finding("springboot-heapdump", "Spring Boot Actuator - Heap Dump Detection", "high", "http",
                            base, base + "/actuator/heapdump", clock,
                            tags=("springboot", "exposure", "misconfig"),
                            desc="Endpoint /actuator/heapdump exposto; heap dumps podem conter segredos.",
                            refs=("https://docs.spring.io/spring-boot/docs/current/reference/html/actuator.html",)))
        out.append(_finding("CVE-2021-41773", "Apache 2.4.49 - Path Traversal and Remote Code Execution",
                            "critical", "http", base, base + "/cgi-bin/.%2e/.%2e/.%2e/etc/passwd", clock,
                            tags=("cve", "cve2021", "apache", "lfi", "kev"), cve=("CVE-2021-41773",),
                            desc="Apache HTTP Server 2.4.49 vulnerável a path traversal (versão detectada).",
                            refs=("https://nvd.nist.gov/vuln/detail/CVE-2021-41773",)))

    for p in ports:
        hp = f"{_url_host(p['host'])}:{p['port']}"
        if p["port"] == 22:
            out.append(_finding("openssh-detect", "OpenSSH Service - Detect", "info", "network", hp, hp, clock,
                                tags=("network", "ssh", "detect"),
                                extracted=("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",)))
            out.append(_finding("CVE-2023-48795", "OpenSSH Terrapin Attack - Detection", "medium", "javascript",
                                hp, hp, clock, tags=("cve", "cve2023", "ssh", "network"),
                                cve=("CVE-2023-48795",),
                                desc="Servidor SSH aceita ChaCha20-Poly1305/EtM, suscetível ao Terrapin.",
                                refs=("https://terrapin-attack.com/",)))
        elif p["port"] == 6379:
            out.append(_finding("exposed-redis", "Redis Server - Unauthenticated Access", "high", "network",
                                hp, hp, clock, tags=("network", "redis", "exposure", "misconfig"),
                                desc="Redis responde a comandos sem autenticação."))
        elif p["port"] == 3306:
            out.append(_finding("mysql-detect", "MySQL - Detect", "info", "network", hp, hp, clock,
                                tags=("network", "mysql", "db", "detect"), extracted=("8.0.35",)))
        elif p["port"] == 9200:
            base = web_url(p["host"], 9200) or hp
            out.append(_finding("elasticsearch", "ElasticSearch - Information Disclosure", "medium", "http",
                                base, base + "/", clock, tags=("elastic", "exposure", "misconfig"),
                                desc="Banner do Elasticsearch acessível sem autenticação."))
        elif p["port"] == 21:
            out.append(_finding("ftp-detect", "FTP Service - Detect", "info", "network", hp, hp, clock,
                                tags=("network", "ftp", "detect"), extracted=("220 (vsFTPd 3.0.5)",)))
    return out


# -------------------------------------------------------------------- facade
def run_scan(
    config: ScanConfig,
    *,
    scope_path: Union[str, Path] = "scope.txt",
    authorized: bool = False,
    store: Optional[RunStore] = None,
    log: Optional[Logger] = None,
    which: Optional[Callable[[str], Optional[str]]] = None,
    runner: Optional[Runner] = None,
) -> Path:
    """Valida autorização/escopo, executa (ou simula) o pipeline e salva o run.

    Devolve o diretório do run salvo.
    """
    log = log or (lambda _msg: None)
    # A autorização vem SEMPRE antes de qualquer outra coisa.
    target, scope = authorize(config.target, scope_path, authorized)
    config.validate()
    store = store or RunStore()
    started = datetime.now(timezone.utc).replace(microsecond=0)
    t0 = time.monotonic()

    if config.demo:
        log("modo DEMO: dados sintéticos, nenhuma requisição de rede")
        ports, urls, findings = generate_demo_data(target, now=started)
        warnings: List[str] = ["run de demonstração: dados sintéticos"]
        stages: Record = {"demo": True}
        tools: Record = {name: "demo" for name in TOOLS}
    else:
        which = which or resolve_binary
        missing = missing_binaries(which)
        if missing:
            raise MissingBinaryError(missing)
        bins = {name: str(which(name)) for name in TOOLS}
        ports, urls, findings, warnings, stages = run_pipeline(
            config, target, scope, bins, log, runner or run_tool
        )
        tools = bins

    finished = datetime.now(timezone.utc).replace(microsecond=0)
    meta: Record = {
        "target": target,
        "demo": bool(config.demo),
        "authorized": True,
        "scope_file": str(scope_path),
        "scope_entries": scope.entries(),
        "started_at": started.isoformat().replace("+00:00", "Z"),
        "finished_at": finished.isoformat().replace("+00:00", "Z"),
        "duration_s": round(time.monotonic() - t0, 2),
        "config": config.as_meta(),
        "tools": tools,
        "stages": stages,
        "warnings": warnings,
        "yzzy_version": __version__,
    }
    return store.save_run(meta, ports, urls, findings, now=started)
