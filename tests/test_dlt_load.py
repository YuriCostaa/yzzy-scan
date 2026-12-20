import sys
from datetime import datetime, timezone

import pytest

from yzzy_scan import cli
from yzzy_scan.dlt_load import DltNotInstalledError, _import_dlt, load_runs, run_rows, table_rows
from yzzy_scan.runner import generate_demo_data
from yzzy_scan.store import RunStore

NOW = datetime(2026, 12, 18, 10, 43, 32, tzinfo=timezone.utc)


@pytest.fixture
def store(runs_dir):
    s = RunStore(runs_dir)
    ports, urls, findings = generate_demo_data("example.com", now=NOW)
    s.save_run({"target": "example.com", "demo": True, "config": {"rate_limit": 10, "exclude_tags": ["dos"]}},
               ports, urls, findings, now=NOW)
    return s


def test_missing_dlt_gives_friendly_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "dlt", None)  # força ImportError
    with pytest.raises(DltNotInstalledError) as exc:
        _import_dlt()
    assert 'pip install "dlt[duckdb]"' in str(exc.value)


def test_cli_load_without_dlt(monkeypatch, store, capsys):
    monkeypatch.setitem(sys.modules, "dlt", None)
    rc = cli.main(["--no-banner", "load", "--runs-dir", str(store.base), "--db", "x.duckdb"])
    assert rc == 4
    assert "dlt" in capsys.readouterr().err


def test_rows_are_flat_and_have_run_id(store):
    run_id = store.latest_run_id()
    rows = list(table_rows(store, "findings", [run_id]))
    assert rows and all(r["run_id"] == run_id for r in rows)
    assert [r["seq"] for r in rows] == list(range(len(rows)))
    assert all(isinstance(r["tags"], str) for r in rows)  # listas achatadas
    summary = list(run_rows(store, [run_id]))[0]
    assert summary["target"] == "example.com"
    assert summary["findings_count"] == len(rows)
    assert summary["exclude_tags"] == "dos"
    with pytest.raises(ValueError):
        list(table_rows(store, "secrets", [run_id]))


def test_load_into_duckdb(store, tmp_path):
    pytest.importorskip("dlt")
    duckdb = pytest.importorskip("duckdb")
    db = tmp_path / "yzzy.duckdb"
    result = load_runs(runs_dir=store.base, db_path=db, pipelines_dir=tmp_path / ".dlt")
    assert result["counts"]["findings"] > 0
    con = duckdb.connect(str(db))
    try:
        n = con.execute("select count(*) from recon.findings").fetchone()[0]
        run_ids = {r[0] for r in con.execute("select distinct run_id from recon.ports").fetchall()}
    finally:
        con.close()
    assert n == result["counts"]["findings"]
    assert run_ids == {store.latest_run_id()}
