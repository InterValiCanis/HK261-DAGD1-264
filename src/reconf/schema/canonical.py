import ipaddress

from urllib.parse import urlsplit, urlunsplit

def canon_domain(d: str) -> str:
    return d.strip().rstrip(".").lower()

def canon_ip(ip: str) -> str:
    return str(ipaddress.ip_address(ip.strip()))

def canon_service(ip: str, port: int, proto: str) -> str:
    return f"{canon_ip(ip)}:{port}/{proto.strip().lower()}"

def canon_technology(name: str) -> str:
    return name.strip().lower()

_DEFAULT_PORTS = {"http": 80, "https": 443}

def canon_url(u: str) -> str:
    parts = urlsplit(u.strip())
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()

    netloc = host
    if parts.port is not None and parts.port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{parts.port}"

    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/")

    return urlunsplit((scheme, netloc, path, parts.query, ""))