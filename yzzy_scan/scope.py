"""Escopo autorizado: domínios, curingas de subdomínio, IPs e CIDRs.

Formato do arquivo (um item por linha, ``#`` inicia comentário)::

    example.com        -> somente o domínio exato
    *.example.com      -> qualquer subdomínio (NÃO inclui o domínio raiz)
    203.0.113.10       -> IP único
    198.51.100.0/28    -> faixa CIDR (IPv4 >= /8, IPv6 >= /32)

Nenhuma resolução DNS é feita: um domínio só está no escopo se estiver
listado por nome (ou coberto por um curinga).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Set, Union
from urllib.parse import urlsplit

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

# Prefixo mínimo aceito em CIDRs do escopo (evita "0.0.0.0/0" por acidente).
MIN_PREFIX = {4: 8, 6: 32}

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_CIDR_LIKE_RE = re.compile(r"^[0-9a-fA-F:.]+/[0-9]+$")


class ScopeError(ValueError):
    """Entrada de escopo ou alvo inválido."""


def _clean_hostname(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host:
        raise ScopeError("hostname vazio")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"hostname inválido: {value!r}") from exc
    if len(host) > 253 or not all(_LABEL_RE.match(label) for label in host.split(".")):
        raise ScopeError(f"hostname inválido: {value!r}")
    return host


def _split_host(raw: str) -> str:
    """Extrai o host de uma URL, ``host:porta`` ou ``[ipv6]:porta``."""
    text = raw if "://" in raw else "//" + raw
    try:
        parts = urlsplit(text)
        host = parts.hostname
        _ = parts.port  # valida a porta (ValueError se inválida)
    except ValueError as exc:
        raise ScopeError(f"alvo inválido: {raw!r}") from exc
    if not host:
        raise ScopeError(f"alvo inválido: {raw!r}")
    return host


def normalize_target(raw: str) -> str:
    """Normaliza um alvo para hostname (minúsculo/IDNA), IP ou CIDR.

    Aceita URLs (``https://app.example.com:8443/x``), ``host:porta``,
    IPs v4/v6 e CIDRs. Lança :class:`ScopeError` se for inválido.
    """
    if raw is None:
        raise ScopeError("alvo vazio")
    text = str(raw).strip()
    if not text:
        raise ScopeError("alvo vazio")
    if any(ch.isspace() for ch in text):
        raise ScopeError(f"alvo inválido (contém espaços): {raw!r}")

    if "/" in text and "://" not in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            pass
        else:
            if net.num_addresses == 1:
                return str(net.network_address)
            return str(net)

    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass

    host = _split_host(text)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return _clean_hostname(host)


@dataclass
class Scope:
    """Conjunto de alvos autorizados."""

    domains: Set[str] = field(default_factory=set)
    wildcards: Set[str] = field(default_factory=set)  # sufixos, sem "*."
    networks: List[IPNetwork] = field(default_factory=list)

    @property
    def is_empty(self) -> bool:
        return not (self.domains or self.wildcards or self.networks)

    def entries(self) -> List[str]:
        items = sorted(self.domains)
        items += sorted(f"*.{w}" for w in self.wildcards)
        items += [str(n) for n in self.networks]
        return items

    def contains(self, target: str) -> bool:
        """True se ``target`` (host, IP, CIDR ou URL) estiver coberto pelo escopo."""
        try:
            value = normalize_target(target)
        except ScopeError:
            return False

        if "/" in value:
            net = ipaddress.ip_network(value)
            return any(net.version == n.version and net.subnet_of(n) for n in self.networks)

        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            addr = None
        if addr is not None:
            return any(addr.version == n.version and addr in n for n in self.networks)

        if value in self.domains:
            return True
        return any(value.endswith("." + suffix) for suffix in self.wildcards)

    __contains__ = contains


def _add_entry(scope: Scope, entry: str) -> None:
    if entry.startswith("*."):
        suffix = _clean_hostname(entry[2:])
        if "." not in suffix:
            raise ScopeError(f"curinga amplo demais: {entry!r} (use *.dominio.tld)")
        scope.wildcards.add(suffix)
        return
    if "*" in entry:
        raise ScopeError(f"curinga só é aceito no formato *.dominio.tld: {entry!r}")

    if "/" in entry and "://" not in entry and _CIDR_LIKE_RE.match(entry):
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError as exc:
            raise ScopeError(f"CIDR inválido: {entry!r}") from exc
        minimum = MIN_PREFIX[net.version]
        if net.prefixlen < minimum:
            raise ScopeError(f"CIDR amplo demais: {entry!r} (mínimo /{minimum})")
        scope.networks.append(net)
        return

    value = normalize_target(entry)
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        scope.domains.add(value)
    else:
        scope.networks.append(ipaddress.ip_network(str(addr)))


def parse_scope(text: str) -> Scope:
    """Interpreta o conteúdo de um arquivo de escopo."""
    scope = Scope()
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            _add_entry(scope, line)
        except ScopeError as exc:
            raise ScopeError(f"escopo, linha {lineno}: {exc}") from None
    return scope


def load_scope(path: Union[str, Path]) -> Scope:
    """Lê e interpreta um arquivo de escopo (UTF-8, BOM tolerado)."""
    return parse_scope(Path(path).read_text(encoding="utf-8-sig"))
