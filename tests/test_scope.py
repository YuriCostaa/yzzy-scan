import pytest

from yzzy_scan.scope import Scope, ScopeError, load_scope, normalize_target, parse_scope


@pytest.fixture
def scope(scope_file) -> Scope:
    return load_scope(scope_file)


def test_parse_ignores_comments_and_blank_lines():
    s = parse_scope("\n# comentário\n  example.org   # inline\n\n10.0.0.0/24\n")
    assert s.domains == {"example.org"}
    assert [str(n) for n in s.networks] == ["10.0.0.0/24"]


def test_bom_is_tolerated(tmp_path):
    p = tmp_path / "scope.txt"
    p.write_bytes("\ufeffexample.org\n".encode("utf-8"))
    assert load_scope(p).contains("example.org")


# ------------------------------------------------------------------ domínios
def test_exact_domain(scope):
    assert scope.contains("example.com")
    assert scope.contains("EXAMPLE.com.")  # case + ponto final


def test_wildcard_subdomain(scope):
    assert scope.contains("app.example.com")
    assert scope.contains("a.b.example.com")


def test_wildcard_does_not_include_apex():
    s = parse_scope("*.example.org\n")
    assert s.contains("www.example.org")
    assert not s.contains("example.org")


def test_exact_domain_does_not_include_subdomains():
    s = parse_scope("example.org\n")
    assert not s.contains("www.example.org")


@pytest.mark.parametrize("target", [
    "evilexample.com",
    "example.com.evil.net",
    "example.co",
    "notexample.com",
    "example.org",
])
def test_lookalike_domains_rejected(scope, target):
    assert not scope.contains(target)


def test_url_and_host_port_targets(scope):
    assert scope.contains("https://App.Example.com:8443/login?x=1")
    assert scope.contains("example.com:443")
    assert normalize_target("https://App.Example.com:8443/login") == "app.example.com"


# ---------------------------------------------------------------------- CIDR
def test_ip_inside_cidr(scope):
    assert scope.contains("203.0.113.1")
    assert scope.contains("203.0.113.15")


def test_ip_outside_cidr(scope):
    assert not scope.contains("203.0.113.16")
    assert not scope.contains("198.51.100.1")


def test_cidr_target_must_be_subnet(scope):
    assert scope.contains("203.0.113.0/29")
    assert scope.contains("203.0.113.0/28")
    assert not scope.contains("203.0.113.0/24")


def test_ipv6(scope):
    assert scope.contains("2001:db8::1")
    assert scope.contains("[2001:db8::1]:443")
    assert not scope.contains("2001:db9::1")
    # IPv4 nunca casa com rede IPv6 e vice-versa
    assert not parse_scope("::/32\n").contains("0.0.0.1")


def test_single_ip_entry():
    s = parse_scope("192.0.2.7\n")
    assert s.contains("192.0.2.7")
    assert not s.contains("192.0.2.8")


# ------------------------------------------------------------------ inválidos
@pytest.mark.parametrize("entry", ["*", "*.com", "0.0.0.0/0", "10.0.0.0/4", "::/0", "foo*.example.com", "exa_mple.com"])
def test_invalid_scope_entries(entry):
    with pytest.raises(ScopeError):
        parse_scope(entry + "\n")


@pytest.mark.parametrize("target", ["", "   ", "http://", "-rf", "a b.com", "exa$mple.com"])
def test_invalid_targets(target):
    with pytest.raises(ScopeError):
        normalize_target(target)


def test_invalid_target_is_not_in_scope(scope):
    assert not scope.contains("-host")
    assert not scope.contains("")
