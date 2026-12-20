"""``yzzy load``: carrega os runs em DuckDB via dlt (dependência opcional).

Tabelas (dataset ``recon``): ``runs``, ``ports``, ``urls``, ``findings`` —
todas com ``run_id``. Carga idempotente (merge por ``run_id`` + ``seq``).

Instalação: ``pip install "dlt[duckdb]"`` ou ``pip install "yzzy-scan[load]"``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Union

from .store import SEVERITIES, TABLES, RunStore

INSTALL_HINT = 'pip install "dlt[duckdb]"   (ou: pip install "yzzy-scan[load]")'


class DltNotInstalledError(RuntimeError):
    """dlt/duckdb não está instalado."""

    def __init__(self, detail: str = "") -> None:
        msg = "o comando 'load' precisa do dlt com destino DuckDB, que não está instalado.\n"
        msg += f"Instale com: {INSTALL_HINT}"
        if detail:
            msg += f"\n(detalhe: {detail})"
        super().__init__(msg)


def _import_dlt() -> Any:
    try:
        import dlt  # type: ignore[import-not-found]
    except ImportError as exc:
        raise DltNotInstalledError(str(exc)) from exc
    try:
        import duckdb  # type: ignore[import-not-found]  # noqa: F401
    except ImportError as exc:
        raise DltNotInstalledError(str(exc)) from exc
    return dlt


def _flatten(value: Any) -> Any:
    """Listas viram texto separado por vírgula; dicts viram JSON (tabelas planas)."""
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return value


def table_rows(store: RunStore, table: str, run_ids: Sequence[str]) -> Iterator[Dict[str, Any]]:
    """Linhas planas de ``table`` para os runs, com ``run_id`` e ``seq``."""
    if table not in TABLES:
        raise ValueError(f"tabela desconhecida: {table}")
    for run_id in run_ids:
        for seq, record in enumerate(store.read_table(run_id, table)):
            row = {key: _flatten(val) for key, val in record.items()}
            row["run_id"] = run_id
            row["seq"] = seq
            yield row


def run_rows(store: RunStore, run_ids: Sequence[str]) -> Iterator[Dict[str, Any]]:
    """Uma linha por run (resumo de meta.json)."""
    for run_id in run_ids:
        meta = store.read_meta(run_id)
        counts = meta.get("counts") or {}
        severity = meta.get("severity") or {}
        config = meta.get("config") or {}
        row: Dict[str, Any] = {
            "run_id": run_id,
            "target": meta.get("target"),
            "demo": bool(meta.get("demo")),
            "started_at": meta.get("started_at"),
            "finished_at": meta.get("finished_at"),
            "duration_s": meta.get("duration_s"),
            "hosts": meta.get("hosts"),
            "ports_count": counts.get("ports", 0),
            "urls_count": counts.get("urls", 0),
            "findings_count": counts.get("findings", 0),
            "rate_limit": config.get("rate_limit"),
            "exclude_tags": _flatten(config.get("exclude_tags") or []),
            "warnings": _flatten(meta.get("warnings") or []),
            "yzzy_version": meta.get("yzzy_version"),
        }
        for sev in SEVERITIES:
            row[f"sev_{sev}"] = int(severity.get(sev, 0))
        yield row


def load_runs(
    runs_dir: Union[str, Path] = "runs",
    db_path: Union[str, Path] = "yzzy.duckdb",
    run_ids: Optional[Sequence[str]] = None,
    dataset: str = "recon",
    pipeline_name: str = "yzzy_scan",
    pipelines_dir: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Carrega runs em DuckDB. Devolve resumo com contagens por tabela."""
    dlt = _import_dlt()
    store = RunStore(runs_dir)
    ids: List[str] = list(run_ids) if run_ids else [m["run_id"] for m in store.list_runs()]
    if not ids:
        raise ValueError(f"nenhum run encontrado em '{runs_dir}'. Rode: yzzy scan <alvo> --demo --authorized")
    for run_id in ids:
        store.read_meta(run_id)  # valida (RunNotFoundError é KeyError)

    db = Path(db_path).resolve()
    data = {table: list(table_rows(store, table, ids)) for table in TABLES}
    runs = list(run_rows(store, ids))

    # run_id parece um timestamp (20261218T104332Z): sem a dica, o dlt o converte em data.
    text_id = {"run_id": {"data_type": "text"}}
    resources = [
        dlt.resource(runs, name="runs", write_disposition="merge", primary_key="run_id", columns=text_id)
    ]
    for table in TABLES:
        resources.append(
            dlt.resource(
                data[table], name=table, write_disposition="merge", primary_key=["run_id", "seq"], columns=text_id
            )
        )

    kwargs: Dict[str, Any] = {"pipeline_name": pipeline_name, "dataset_name": dataset}
    if pipelines_dir is not None:
        kwargs["pipelines_dir"] = str(pipelines_dir)
    factory = getattr(getattr(dlt, "destinations", None), "duckdb", None)
    if callable(factory):
        pipeline = dlt.pipeline(destination=factory(str(db)), **kwargs)
        info = pipeline.run(resources)
    else:  # dlt antigo sem dlt.destinations.duckdb(...)
        pipeline = dlt.pipeline(destination="duckdb", **kwargs)
        info = pipeline.run(resources, credentials=str(db))

    return {
        "db": str(db),
        "dataset": dataset,
        "run_ids": ids,
        "counts": {"runs": len(runs), **{t: len(rows) for t, rows in data.items()}},
        "info": str(info),
    }
