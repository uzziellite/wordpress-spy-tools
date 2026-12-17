"""HTTP plumbing shared by every command: target normalisation and session setup."""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

import requests
import urllib3
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from . import __version__

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
)
TOOL_USER_AGENT = f"wpspy/{__version__}"


@dataclass
class HttpOptions:
    """Connection settings every command shares."""

    timeout: float = 10.0
    retries: int = 2
    verify_tls: bool = True
    user_agent: str = DEFAULT_USER_AGENT
    extra_headers: dict[str, str] = field(default_factory=dict)
    proxy: str | None = None
    pool_size: int = 10


def parse_header(raw: str) -> tuple[str, str]:
    """Parse a ``"Name: value"`` command-line header."""
    name, sep, value = raw.partition(":")
    if not sep or not name.strip():
        raise ValueError(f"invalid header {raw!r}, expected 'Name: value'")
    return name.strip(), value.strip()


def build_session(opts: HttpOptions) -> requests.Session:
    """Create a session with retry/backoff, pooled connections and the configured headers."""
    session = requests.Session()
    retry = Retry(
        total=opts.retries,
        connect=opts.retries,
        read=opts.retries,
        backoff_factor=0.5,
        status_forcelist=(429, 502, 503, 504),
        allowed_methods=frozenset({"GET", "HEAD"}),
        respect_retry_after_header=True,
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        max_retries=retry, pool_connections=opts.pool_size, pool_maxsize=opts.pool_size
    )
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    # Merge, never replace: a custom header must not drop the User-Agent.
    session.headers.update(
        {
            "User-Agent": opts.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
    )
    session.headers.update(opts.extra_headers)
    session.verify = opts.verify_tls
    if not opts.verify_tls:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    if opts.proxy:
        session.proxies = {"http": opts.proxy, "https": opts.proxy}
    return session


def split_target(target: str) -> tuple[str | None, str, int | None, str]:
    """Split user input into (scheme, hostname, port, path) without touching path case."""
    raw = (target or "").strip()
    if not raw:
        raise ValueError("empty target")
    if "://" not in raw:
        raw = "//" + raw  # let urlsplit see the host instead of treating it as a path
    parts = urlsplit(raw)
    scheme = parts.scheme.lower() or None
    if scheme not in (None, "http", "https"):
        raise ValueError(f"unsupported scheme {parts.scheme!r}")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError(f"invalid target {target!r}")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"invalid port in {target!r}") from exc
    return scheme, host, port, parts.path


def _netloc(host: str, port: int | None) -> str:
    h = f"[{host}]" if ":" in host else host
    return f"{h}:{port}" if port else h


def tls_available(host: str, port: int = 443, timeout: float = 5.0) -> bool:
    """True when something on host:port completes a TLS handshake (certificate not verified)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (OSError, ssl.SSLError):
        return False


def normalize_base_url(target: str, timeout: float = 5.0, probe: bool = True) -> str:
    """Return the target as ``scheme://host[:port]/path/`` with a trailing slash.

    The path is kept so WordPress installs in a subdirectory (``/blog``) work.
    Without a scheme, HTTPS is used if the host completes a TLS handshake, otherwise HTTP.
    """
    scheme, host, port, path = split_target(target)
    if scheme is None:
        if probe:
            scheme = "https" if tls_available(host, port or 443, timeout) else "http"
        else:
            scheme = "https"
    if not path.endswith("/"):
        path += "/"
    return urlunsplit((scheme, _netloc(host, port), path, "", ""))


def join(base_url: str, *parts: str) -> str:
    """Join path segments onto a base URL that ends with ``/``, keeping its subdirectory."""
    url = base_url if base_url.endswith("/") else base_url + "/"
    kept = [p for p in parts if p and p.strip("/")]
    path = "/".join(p.strip("/") for p in kept)
    if kept and kept[-1].endswith("/"):
        path += "/"  # a trailing slash on the last part is meaningful (directories)
    return url + path
