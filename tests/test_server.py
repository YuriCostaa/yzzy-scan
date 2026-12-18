import http.client
import json
import threading
from datetime import datetime, timezone

import pytest

from yzzy_scan.runner import generate_demo_data
from yzzy_scan.server import make_server
from yzzy_scan.store import RunStore


@pytest.fixture
def server(runs_dir):
    ports, urls, findings = generate_demo_data("example.com")
    path = RunStore(runs_dir).save_run({"target": "example.com", "demo": True}, ports, urls, findings,
                                       now=datetime(2026, 12, 18, 10, 43, 32, tzinfo=timezone.utc))
    httpd = make_server(runs_dir, "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, path.name
    finally:
        httpd.shutdown()
        httpd.server_close()


def _get(httpd, path, host=None):
    conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=5)
    headers = {"Host": host} if host else {}
    conn.request("GET", path, headers=headers)
    res = conn.getresponse()
    body = res.read()
    conn.close()
    return res, body


def test_dashboard_html_served_with_csp_nonce(server):
    httpd, _ = server
    res, body = _get(httpd, "/")
    assert res.status == 200
    assert res.getheader("Content-Type").startswith("text/html")
    html = body.decode("utf-8")
    assert "yzzy" in html
    assert "__YZZY_NONCE__" not in html
    csp = res.getheader("Content-Security-Policy")
    assert "default-src 'none'" in csp and "'nonce-" in csp
    nonce = csp.split("'nonce-")[1].split("'")[0]
    assert f'nonce="{nonce}"' in html
    assert "http://" not in html.replace("http://www.w3.org/2000/svg", "")  # sem CDN
    assert res.getheader("X-Content-Type-Options") == "nosniff"


def test_api_runs_and_run_detail(server):
    httpd, run_id = server
    res, body = _get(httpd, "/api/runs")
    assert res.status == 200
    runs = json.loads(body)
    assert [r["run_id"] for r in runs] == [run_id]

    res, body = _get(httpd, f"/api/runs/{run_id}")
    assert res.status == 200
    data = json.loads(body)
    assert set(data) == {"meta", "ports", "urls", "findings"}
    assert data["meta"]["counts"]["findings"] == len(data["findings"]) > 0


@pytest.mark.parametrize("path", ["/api/runs/..%2F..%2Fetc%2Fpasswd", "/api/runs/nope", "/etc/passwd", "/../meta.json"])
def test_not_found_and_traversal(server, path):
    httpd, _ = server
    res, _ = _get(httpd, path)
    assert res.status == 404


def test_rejects_foreign_host_header(server):
    httpd, _ = server
    res, _ = _get(httpd, "/api/runs", host="evil.example:8787")
    assert res.status == 403
    res, _ = _get(httpd, "/api/runs", host="localhost:8787")
    assert res.status == 200
