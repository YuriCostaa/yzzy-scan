"""Persistência dos runs em ``runs/<timestamp>/``.

Cada run contém::

    ports.jsonl     findings de porta (naabu)
    urls.jsonl      URLs descobertas (katana)
    findings.jsonl  vulnerabilidades/misconfigs (nuclei)
    meta.json       metadados (alvo, config, contagens, avisos)

``meta.json`` é gravado por último: runs incompletos não aparecem na lista.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
TABLES = ("ports", "urls", "findings")
RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z(?:-[0-9]{1,4})?")

PathLike = Union[str, Path]


class RunNotFoundError(KeyError):
    """Run inexistente ou identificador inválido."""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def severity_counts(findings: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    counts = {sev: 0 for sev in SEVERITIES}
    for finding in findings:
        sev = str(finding.get("severity") or "unknown").lower()
        counts[sev if sev in counts else "unknown"] += 1
    return counts


def write_jsonl(path: PathLike, records: Iterable[Dict[str, Any]]) -> int:
    count = 0
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        for record in records:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            count += 1
    return count


def read_jsonl(path: PathLike) -> List[Dict[str, Any]]:
    """Lê JSONL ignorando linhas vazias ou corrompidas."""
    path = Path(path)
    if not path.is_file():
        return []
    records: List[Dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
    return records


def _sort_key(run_id: str) -> Tuple[str, int]:
    stamp, _, suffix = run_id.partition("-")
    return stamp, int(suffix or 1)


class RunStore:
    """Diretório de runs (padrão: ``./runs``)."""

    def __init__(self, base: PathLike = "runs") -> None:
        self.base = Path(base)

    # ------------------------------------------------------------------ write
    def _allocate(self, now: datetime) -> Tuple[str, Path]:
        self.base.mkdir(parents=True, exist_ok=True)
        if now.tzinfo is None:
            now = now.replace(tzinfo=timezone.utc)
        stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        for n in range(1, 10000):
            run_id = stamp if n == 1 else f"{stamp}-{n}"
            path = self.base / run_id
            try:
                path.mkdir()
            except FileExistsError:
                continue
            return run_id, path
        raise RuntimeError("não foi possível alocar diretório para o run")

    def save_run(
        self,
        meta: Dict[str, Any],
        ports: Iterable[Dict[str, Any]],
        urls: Iterable[Dict[str, Any]],
        findings: Iterable[Dict[str, Any]],
        now: Optional[datetime] = None,
    ) -> Path:
        """Grava um run completo e devolve o diretório criado."""
        ports, urls, findings = list(ports), list(urls), list(findings)
        run_id, path = self._allocate(now or datetime.now(timezone.utc))
        counts = {
            "ports": write_jsonl(path / "ports.jsonl", ports),
            "urls": write_jsonl(path / "urls.jsonl", urls),
            "findings": write_jsonl(path / "findings.jsonl", findings),
        }
        full_meta = dict(meta)
        full_meta.update(
            run_id=run_id,
            counts=counts,
            severity=severity_counts(findings),
            hosts=len({p.get("host") or p.get("ip") for p in ports if p.get("host") or p.get("ip")}),
        )
        full_meta.setdefault("saved_at", utc_now_iso())
        (path / "meta.json").write_text(
            json.dumps(full_meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        return path

    # ------------------------------------------------------------------- read
    def run_dir(self, run_id: str) -> Path:
        if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
            raise RunNotFoundError(run_id)
        path = self.base / run_id
        if not (path / "meta.json").is_file():
            raise RunNotFoundError(run_id)
        return path

    def read_meta(self, run_id: str) -> Dict[str, Any]:
        path = self.run_dir(run_id)
        try:
            meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RunNotFoundError(run_id) from exc
        if not isinstance(meta, dict):
            raise RunNotFoundError(run_id)
        meta["run_id"] = run_id
        return meta

    def read_table(self, run_id: str, table: str) -> List[Dict[str, Any]]:
        if table not in TABLES:
            raise ValueError(f"tabela desconhecida: {table}")
        return read_jsonl(self.run_dir(run_id) / f"{table}.jsonl")

    def list_runs(self) -> List[Dict[str, Any]]:
        """Metadados de todos os runs, do mais recente para o mais antigo."""
        if not self.base.is_dir():
            return []
        metas = []
        for child in self.base.iterdir():
            if not child.is_dir() or not RUN_ID_RE.fullmatch(child.name):
                continue
            try:
                metas.append(self.read_meta(child.name))
            except RunNotFoundError:
                continue
        metas.sort(key=lambda m: _sort_key(m["run_id"]), reverse=True)
        return metas

    def latest_run_id(self) -> Optional[str]:
        runs = self.list_runs()
        return runs[0]["run_id"] if runs else None

    def load_run(self, run_id: str) -> Dict[str, Any]:
        meta = self.read_meta(run_id)
        data: Dict[str, Any] = {"meta": meta}
        for table in TABLES:
            data[table] = self.read_table(run_id, table)
        return data
