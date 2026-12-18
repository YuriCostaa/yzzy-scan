import json
from datetime import datetime, timezone

import pytest

from yzzy_scan.store import RunNotFoundError, RunStore, read_jsonl, severity_counts

NOW = datetime(2026, 12, 18, 10, 43, 32, tzinfo=timezone.utc)

PORTS = [{"host": "example.com", "ip": "203.0.113.5", "port": 443, "protocol": "tcp"},
         {"host": "example.com", "ip": "203.0.113.5", "port": 22, "protocol": "tcp"}]
URLS = [{"url": "https://example.com/", "method": "GET", "status_code": 200}]
FINDINGS = [{"template_id": "git-config", "severity": "medium", "name": "Git Config ção"},
            {"template_id": "tech-detect", "severity": "info"},
            {"template_id": "weird", "severity": "bogus"}]


def test_save_and_load_roundtrip(runs_dir):
    store = RunStore(runs_dir)
    path = store.save_run({"target": "example.com", "demo": False}, PORTS, URLS, FINDINGS, now=NOW)

    assert path.parent == runs_dir
    assert path.name == "20261218T104332Z"
    assert sorted(p.name for p in path.iterdir()) == ["findings.jsonl", "meta.json", "ports.jsonl", "urls.jsonl"]

    data = store.load_run(path.name)
    assert data["ports"] == PORTS
    assert data["urls"] == URLS
    assert data["findings"] == FINDINGS  # unicode preservado
    meta = data["meta"]
    assert meta["run_id"] == path.name
    assert meta["counts"] == {"ports": 2, "urls": 1, "findings": 3}
    assert meta["severity"]["medium"] == 1
    assert meta["severity"]["info"] == 1
    assert meta["severity"]["unknown"] == 1
    assert meta["hosts"] == 1


def test_run_id_collision_gets_suffix_and_order(runs_dir):
    store = RunStore(runs_dir)
    first = store.save_run({"target": "a"}, [], [], [], now=NOW)
    second = store.save_run({"target": "b"}, [], [], [], now=NOW)
    later = store.save_run({"target": "c"}, [], [], [], now=NOW.replace(minute=59))
    assert first.name == "20261218T104332Z"
    assert second.name == "20261218T104332Z-2"
    ids = [m["run_id"] for m in store.list_runs()]
    assert ids == [later.name, second.name, first.name]
    assert store.latest_run_id() == later.name


def test_incomplete_or_foreign_dirs_are_ignored(runs_dir):
    store = RunStore(runs_dir)
    store.save_run({"target": "a"}, [], [], [], now=NOW)
    (runs_dir / "20261218T000000Z").mkdir()          # sem meta.json (incompleto)
    (runs_dir / "qualquer-coisa").mkdir()             # nome inválido
    bad = runs_dir / "20261218T000001Z"
    bad.mkdir()
    (bad / "meta.json").write_text("{corrompido", encoding="utf-8")
    assert [m["run_id"] for m in store.list_runs()] == ["20261218T104332Z"]


@pytest.mark.parametrize("run_id", ["../etc", "..\\..\\windows", "20261218T104332Z/../x", "", "nope",
                                    "20261218T104332Z\n"])
def test_invalid_run_ids_rejected(runs_dir, run_id):
    store = RunStore(runs_dir)
    store.save_run({"target": "a"}, [], [], [], now=NOW)
    with pytest.raises(RunNotFoundError):
        store.load_run(run_id)


def test_list_runs_without_dir(tmp_path):
    assert RunStore(tmp_path / "nao-existe").list_runs() == []


def test_read_jsonl_skips_bad_lines(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text('{"a": 1}\n\nnot json\n[1,2]\n{"b": 2}\n', encoding="utf-8")
    assert read_jsonl(p) == [{"a": 1}, {"b": 2}]
    assert read_jsonl(tmp_path / "missing.jsonl") == []


def test_severity_counts():
    counts = severity_counts(FINDINGS)
    assert counts == {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 1, "unknown": 1}


def test_meta_is_valid_json(runs_dir):
    path = RunStore(runs_dir).save_run({"target": "a", "warnings": ["x"]}, [], [], [], now=NOW)
    meta = json.loads((path / "meta.json").read_text(encoding="utf-8"))
    assert meta["warnings"] == ["x"]
    assert "saved_at" in meta
