import json
from datetime import datetime, timezone

from yzzy_scan import cli
from yzzy_scan.runner import generate_demo_data
from yzzy_scan.scope import load_scope
from yzzy_scan.store import SEVERITIES, RunStore

FIXED_NOW = datetime(2026, 12, 18, 10, 43, 32, tzinfo=timezone.utc)


def test_cli_demo_creates_run(scope_file, runs_dir, capsys, no_network):
    rc = cli.main(["--no-color", "scan", "example.com", "--demo", "--authorized",
                   "--scope", str(scope_file), "--runs-dir", str(runs_dir)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "__     __" in out  # logo ASCII
    run_dirs = [p for p in runs_dir.iterdir() if p.is_dir()]
    assert len(run_dirs) == 1
    run_dir = run_dirs[0]
    for name in ("ports.jsonl", "urls.jsonl", "findings.jsonl", "meta.json"):
        assert (run_dir / name).is_file(), name

    meta = json.loads((run_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["demo"] is True
    assert meta["target"] == "example.com"
    assert meta["run_id"] == run_dir.name
    assert meta["config"]["rate_limit"] == 10
    assert {"dos", "fuzz", "intrusive"} <= set(meta["config"]["exclude_tags"])

    for table in ("ports", "urls", "findings"):
        lines = (run_dir / f"{table}.jsonl").read_text(encoding="utf-8").splitlines()
        assert len(lines) == meta["counts"][table] > 0
        for line in lines:
            json.loads(line)
    assert sum(meta["severity"].values()) == meta["counts"]["findings"]
    assert run_dir.name in out


def test_demo_data_is_realistic_and_in_scope(scope_file):
    scope = load_scope(scope_file)
    ports, urls, findings = generate_demo_data("example.com", now=FIXED_NOW)

    assert {22, 80, 443} <= {p["port"] for p in ports}
    assert all(p["ip"].startswith("203.0.113.") for p in ports)  # TEST-NET-3
    assert all(scope.contains(u["url"]) for u in urls)
    assert all(scope.contains(f["matched_at"]) or scope.contains(f["host"]) for f in findings)

    severities = {f["severity"] for f in findings}
    assert {"critical", "high", "medium", "low", "info"} <= severities
    assert severities <= set(SEVERITIES)
    for f in findings:
        assert f["template_id"] and f["name"]
        assert isinstance(f["tags"], list)
    assert all(u["url"].startswith(("http://", "https://")) for u in urls)
    assert any(u["source"] == "seed" for u in urls)


def test_demo_data_is_deterministic():
    a = generate_demo_data("example.com", now=FIXED_NOW)
    b = generate_demo_data("example.com", now=FIXED_NOW)
    assert a == b
    c = generate_demo_data("app.example.com", now=FIXED_NOW)
    assert c != a


def test_demo_cidr_target(scope_file):
    scope = load_scope(scope_file)
    ports, urls, findings = generate_demo_data("203.0.113.0/29", now=FIXED_NOW)
    hosts = {p["host"] for p in ports}
    assert hosts == {"203.0.113.1", "203.0.113.2", "203.0.113.3"}
    assert all(scope.contains(h) for h in hosts)
    assert all(scope.contains(u["url"]) for u in urls)


def test_two_demo_runs_get_distinct_dirs(scope_file, runs_dir, no_network):
    args = ["--no-banner", "scan", "example.com", "--demo", "--authorized",
            "--scope", str(scope_file), "--runs-dir", str(runs_dir)]
    assert cli.main(args) == 0
    assert cli.main(args) == 0
    runs = RunStore(runs_dir).list_runs()
    assert len(runs) == 2
    assert runs[0]["run_id"] != runs[1]["run_id"]
