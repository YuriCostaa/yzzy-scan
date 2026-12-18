"""Pipeline real com binários simulados (sem rede, sem subprocess)."""

import json

import pytest

from yzzy_scan import cli
from yzzy_scan.runner import (
    MissingBinaryError,
    ScanConfig,
    ToolResult,
    install_help,
    normalize_finding,
    normalize_port,
    normalize_url,
    parse_jsonl,
    run_scan,
)
from yzzy_scan.store import RunStore

NAABU_OUT = [
    {"host": "example.com", "ip": "203.0.113.5", "port": 443, "protocol": "tcp", "timestamp": "2026-12-18T10:00:00Z"},
    {"host": "example.com", "ip": "203.0.113.5", "port": {"Port": 22, "Protocol": 0}},  # formato antigo
    {"host": "example.com", "ip": "203.0.113.5", "port": 443, "protocol": "tcp"},  # duplicado
]
KATANA_OUT = [
    {"timestamp": "t", "request": {"method": "GET", "endpoint": "https://example.com/login", "source": "https://example.com", "tag": "a"},
     "response": {"status_code": 200, "headers": {"content_type": "text/html; charset=utf-8"}}},
    {"request": {"method": "GET", "endpoint": "https://cdn.evil.net/app.js"}, "response": {"status_code": 200}},
    {"endpoint": "https://www.example.com/legacy", "status_code": "301"},  # formato antigo
]
NUCLEI_OUT = [
    {"template-id": "git-config", "info": {"name": "Git Config", "severity": "medium", "tags": ["git", "exposure"],
                                            "classification": {"cve-id": None}},
     "type": "http", "host": "https://example.com", "matched-at": "https://example.com/.git/config"},
    {"template-id": "x", "info": {"name": "Fora", "severity": "high"}, "host": "https://evil.net", "matched-at": "https://evil.net/x"},
    {"template-id": "odd", "info": {"severity": "WEIRD", "tags": "a,b"}, "host": "example.com:22", "matched-at": "example.com:22"},
]


class FakeRunner:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, timeout):
        self.calls.append((list(cmd), timeout))
        name = cmd[0]
        if name == "naabu":
            return ToolResult(records=NAABU_OUT)
        if name == "katana":
            return ToolResult(records=KATANA_OUT, returncode=1, stderr="aviso qualquer")
        if name == "nuclei":
            return ToolResult(records=NUCLEI_OUT, timed_out=True, returncode=None)
        raise AssertionError(f"binário inesperado: {name}")


def test_pipeline_with_fake_tools(scope_file, runs_dir, no_network):
    runner = FakeRunner()
    path = run_scan(ScanConfig(target="example.com"), scope_path=scope_file, authorized=True,
                    store=RunStore(runs_dir), which=lambda n: n, runner=runner)
    data = RunStore(runs_dir).load_run(path.name)

    # ordem e flags de segurança
    names = [c[0][0] for c in runner.calls]
    assert names == ["naabu", "katana", "nuclei"]
    naabu_cmd, katana_cmd, nuclei_cmd = (c[0] for c in runner.calls)
    assert naabu_cmd[naabu_cmd.index("-rate") + 1] == "10"
    assert naabu_cmd[naabu_cmd.index("-host") + 1] == "example.com"
    assert "-json" in naabu_cmd and "-top-ports" in naabu_cmd
    assert "-jsonl" in katana_cmd and katana_cmd[katana_cmd.index("-fs") + 1] == "fqdn"
    assert katana_cmd[katana_cmd.index("-rl") + 1] == "10"
    etags = nuclei_cmd[nuclei_cmd.index("-etags") + 1].split(",")
    assert {"dos", "fuzz", "intrusive"} <= set(etags)
    assert "-ni" in nuclei_cmd and "-jsonl" in nuclei_cmd
    assert nuclei_cmd[nuclei_cmd.index("-rl") + 1] == "10"
    assert all(timeout == 900 for _, timeout in runner.calls)

    # normalização + escopo
    assert sorted(p["port"] for p in data["ports"]) == [22, 443]
    urls = {u["url"] for u in data["urls"]}
    assert "https://example.com" in urls  # seed
    assert "https://example.com/login" in urls
    assert "https://www.example.com/legacy" in urls
    assert not any("evil" in u for u in urls)
    login = next(u for u in data["urls"] if u["url"].endswith("/login"))
    assert login["content_type"] == "text/html" and login["status_code"] == 200

    ids = {f["template_id"] for f in data["findings"]}
    assert ids == {"git-config", "odd"}
    odd = next(f for f in data["findings"] if f["template_id"] == "odd")
    assert odd["severity"] == "unknown" and odd["tags"] == ["a", "b"]

    meta = data["meta"]
    assert meta["demo"] is False
    warnings = " | ".join(meta["warnings"])
    assert "fora do escopo" in warnings
    assert "katana: saiu com código 1" in warnings
    assert "nuclei: timeout" in warnings

    # nuclei recebeu as URLs + serviço não-web (ssh)
    targets_file_arg = nuclei_cmd[nuclei_cmd.index("-l") + 1]
    assert targets_file_arg.endswith("targets.txt")


def test_missing_binaries_message(scope_file, runs_dir):
    with pytest.raises(MissingBinaryError) as exc:
        run_scan(ScanConfig(target="example.com"), scope_path=scope_file, authorized=True,
                 store=RunStore(runs_dir), which=lambda n: None if n != "katana" else "katana")
    msg = str(exc.value)
    assert exc.value.missing == ["naabu", "nuclei"]
    assert "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest" in msg
    assert "github.com/projectdiscovery/nuclei/releases" in msg
    assert "--demo" in msg
    assert not runs_dir.exists()


def test_cli_missing_binaries_exit_code(scope_file, runs_dir, capsys, monkeypatch):
    monkeypatch.setattr("yzzy_scan.runner.resolve_binary", lambda name: None)
    rc = cli.main(["--no-banner", "scan", "example.com", "--authorized",
                   "--scope", str(scope_file), "--runs-dir", str(runs_dir)])
    assert rc == 3
    assert "go install" in capsys.readouterr().err


def test_cli_rejects_bad_ports(scope_file, runs_dir, capsys):
    rc = cli.main(["--no-banner", "scan", "example.com", "--demo", "--authorized", "--ports", "1-65535;rm",
                   "--scope", str(scope_file), "--runs-dir", str(runs_dir)])
    assert rc == 2
    assert "--ports" in capsys.readouterr().err


def test_install_help_lists_all_tools():
    text = install_help(["naabu", "katana", "nuclei"])
    for tool in ("naabu", "katana", "nuclei"):
        assert f"github.com/projectdiscovery/{tool}" in text


def test_parsers_are_tolerant():
    assert list(parse_jsonl('[INF] banner\n{"a":1}\n{broken\n')) == [{"a": 1}]
    assert normalize_port({"host": "h", "port": "abc"}) is None
    assert normalize_port({"ip": "203.0.113.1", "port": 8080})["service"] == "http-proxy"
    assert normalize_url({"request": {"endpoint": "javascript:alert(1)"}}) is None
    assert normalize_finding({"info": {}}) is None
    f = normalize_finding(json.loads('{"template-id":"t","info":{"severity":"HIGH","reference":"https://a"}}'))
    assert f["severity"] == "high" and f["reference"] == ["https://a"]
