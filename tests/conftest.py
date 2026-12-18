import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


SCOPE_TEXT = """\
# escopo de teste
example.com
*.example.com
203.0.113.0/28
2001:db8::/48
"""


@pytest.fixture
def scope_file(tmp_path: Path) -> Path:
    path = tmp_path / "scope.txt"
    path.write_text(SCOPE_TEXT, encoding="utf-8")
    return path


@pytest.fixture
def runs_dir(tmp_path: Path) -> Path:
    return tmp_path / "runs"


@pytest.fixture
def no_network(monkeypatch):
    """Falha o teste se houver subprocess ou conexão de rede."""

    def boom(*_args, **_kwargs):
        raise AssertionError("subprocess/rede não permitido neste teste")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    return boom
