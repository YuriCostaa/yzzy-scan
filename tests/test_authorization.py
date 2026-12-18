import pytest

from yzzy_scan import cli
from yzzy_scan.runner import AuthorizationError, ScanConfig, authorize, run_scan
from yzzy_scan.store import RunStore


def _out(capsys) -> str:
    captured = capsys.readouterr()
    return captured.out + captured.err


def test_cli_refuses_without_authorized_flag(scope_file, runs_dir, capsys, no_network):
    rc = cli.main(["--no-banner", "--no-color", "scan", "example.com", "--demo",
                   "--scope", str(scope_file), "--runs-dir", str(runs_dir)])
    assert rc == 2
    out = _out(capsys)
    assert "ABORTADO" in out
    assert "--authorized" in out
    assert not runs_dir.exists()


def test_cli_refuses_real_scan_without_authorized_flag(scope_file, runs_dir, capsys, no_network):
    """Mesmo sem --demo, nada é executado (no_network falharia o teste)."""
    rc = cli.main(["--no-banner", "--no-color", "scan", "example.com",
                   "--scope", str(scope_file), "--runs-dir", str(runs_dir)])
    assert rc == 2
    assert "--authorized" in _out(capsys)
    assert not runs_dir.exists()


def test_cli_refuses_target_out_of_scope(scope_file, runs_dir, capsys, no_network):
    rc = cli.main(["--no-banner", "--no-color", "scan", "evil.org", "--demo", "--authorized",
                   "--scope", str(scope_file), "--runs-dir", str(runs_dir)])
    assert rc == 2
    out = _out(capsys)
    assert "fora do escopo" in out
    assert "evil.org" in out
    assert not runs_dir.exists()


def test_cli_refuses_when_scope_file_missing(tmp_path, runs_dir, capsys, no_network):
    rc = cli.main(["--no-banner", "--no-color", "scan", "example.com", "--demo", "--authorized",
                   "--scope", str(tmp_path / "nao-existe.txt"), "--runs-dir", str(runs_dir)])
    assert rc == 2
    out = _out(capsys)
    assert "não encontrado" in out
    assert "scope.example.txt" in out


def test_cli_refuses_empty_scope(tmp_path, runs_dir, capsys, no_network):
    scope = tmp_path / "scope.txt"
    scope.write_text("# só comentários\n", encoding="utf-8")
    rc = cli.main(["--no-banner", "scan", "example.com", "--demo", "--authorized",
                   "--scope", str(scope), "--runs-dir", str(runs_dir)])
    assert rc == 2
    assert "vazio" in _out(capsys)


def test_cli_refuses_invalid_scope_entry(tmp_path, runs_dir, capsys, no_network):
    scope = tmp_path / "scope.txt"
    scope.write_text("0.0.0.0/0\n", encoding="utf-8")
    rc = cli.main(["--no-banner", "scan", "example.com", "--demo", "--authorized",
                   "--scope", str(scope), "--runs-dir", str(runs_dir)])
    assert rc == 2
    assert "amplo demais" in _out(capsys)


def test_authorize_requires_flag_even_if_in_scope(scope_file):
    with pytest.raises(AuthorizationError, match="--authorized"):
        authorize("example.com", scope_file, authorized=False)


def test_authorize_ok(scope_file):
    target, scope = authorize("https://API.example.com/v1", scope_file, authorized=True)
    assert target == "api.example.com"
    assert scope.contains(target)


def test_run_scan_checks_authorization_before_binaries(scope_file, runs_dir):
    calls = []

    def which(name):
        calls.append(name)
        return None

    with pytest.raises(AuthorizationError):
        run_scan(ScanConfig(target="example.com"), scope_path=scope_file, authorized=False,
                 store=RunStore(runs_dir), which=which)
    assert calls == []
