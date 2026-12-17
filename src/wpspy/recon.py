"""Domain reconnaissance: DNS, WHOIS, TLS, HTTP security headers, WordPress core version, ports."""

from __future__ import annotations

import concurrent.futures as cf
import os
import shutil
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from . import versions
from .http import join

RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
PORT_SPEC_HELP = "a range (1-1000), a list (22,80,443), or topN (top100)"


# ------------------------------------------------------------------------- targets


def apex_domain(host: str) -> str:
    """Drop a leading ``www.``. WHOIS and zone records live on the registered domain."""
    return host[4:] if host.startswith("www.") else host


def resolve_addresses(host: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {"ipv4": [], "ipv6": []}
    for family, _t, _p, _c, sockaddr in socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP):
        key = "ipv4" if family == socket.AF_INET else "ipv6"
        if sockaddr[0] not in out[key]:
            out[key].append(sockaddr[0])
    return out


# ----------------------------------------------------------------------------- DNS


def dns_records(host: str, timeout: float = 5.0) -> list[dict[str, str]]:
    import dns.exception
    import dns.resolver

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    names = [host] if apex_domain(host) == host else [host, apex_domain(host)]
    rows: list[dict[str, str]] = []
    for name in names:
        for rtype in RECORD_TYPES:
            try:
                answers = resolver.resolve(name, rtype)
            except (
                dns.resolver.NoAnswer,
                dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers,
                dns.resolver.YXDOMAIN,
            ):
                continue
            except dns.exception.Timeout:
                rows.append({"Name": name, "Type": rtype, "Value": "(timeout)"})
                continue
            for rdata in answers:
                row = {"Name": name, "Type": rtype, "Value": rdata.to_text()}
                if row not in rows:
                    rows.append(row)
    return rows


# --------------------------------------------------------------------------- WHOIS


def whois_lookup(host: str, timeout: float = 10.0) -> dict[str, object]:
    import whois

    def first(v):
        return v[0] if isinstance(v, list) and v else v

    try:
        info = whois.whois(apex_domain(host), timeout=int(timeout), quiet=True)
    except Exception as exc:  # python-whois raises many unrelated exception types
        return {"Error": str(exc)}
    names = info.get("name_servers") or []
    if isinstance(names, str):
        names = [names]
    return {
        "Domain": first(info.get("domain_name")),
        "Registrar": info.get("registrar"),
        "Created": first(info.get("creation_date")),
        "Updated": first(info.get("updated_date")),
        "Expires": first(info.get("expiration_date")),
        "Name servers": ", ".join(sorted({str(n).lower() for n in names})) or None,
        "DNSSEC": first(info.get("dnssec")),
    }


# ----------------------------------------------------------------------------- TLS


def tls_info(host: str, port: int = 443, timeout: float = 10.0) -> dict[str, object]:
    """Certificate and protocol details; verification failures are reported, not raised."""
    result: dict[str, object] = {}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                result["Valid"] = True
                result["Protocol"] = tls.version()
                result["Cipher"] = (tls.cipher() or ("?",))[0]
    except ssl.SSLCertVerificationError as exc:
        result["Valid"] = False
        result["Verification error"] = exc.verify_message or str(exc)
        cert = {}
        # Still report the protocol the server negotiates.
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with insecure.wrap_socket(sock, server_hostname=host) as tls:
                    result["Protocol"] = tls.version()
                    result["Cipher"] = (tls.cipher() or ("?",))[0]
        except (OSError, ssl.SSLError):
            pass
    except (OSError, ssl.SSLError) as exc:
        return {"Error": str(exc)}

    if cert:
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        result["Subject"] = subject.get("commonName")
        result["Issuer"] = issuer.get("organizationName") or issuer.get("commonName")
        sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        result["SANs"] = ", ".join(sans[:10]) + (
            f" (+{len(sans) - 10} more)" if len(sans) > 10 else ""
        )
        not_after = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        result["Not before"] = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(cert["notBefore"]), timezone.utc
        ).isoformat()
        result["Expires"] = not_after.isoformat()
        result["Days left"] = (not_after - datetime.now(timezone.utc)).days
    return result


# ------------------------------------------------------------------ HTTP headers


@dataclass
class HeaderCheck:
    check: str
    value: str
    status: str  # ok | warn | fail | info
    note: str

    def as_row(self) -> dict[str, str]:
        return {"Check": self.check, "Status": self.status, "Value": self.value, "Note": self.note}


def _cookies(resp: requests.Response) -> list[str]:
    raw = getattr(resp.raw, "headers", None)
    if raw is not None and hasattr(raw, "getlist"):
        return list(raw.getlist("Set-Cookie"))
    v = resp.headers.get("Set-Cookie")
    return [v] if v else []


def analyze_headers(
    resp: requests.Response,
    cors_probe: requests.Response | None = None,
    extra_cookies: list[str] | None = None,
) -> list[HeaderCheck]:
    """Grade security headers on a response. Pure apart from reading ``resp``."""
    h = resp.headers
    https = urlsplit(resp.url).scheme == "https"
    checks: list[HeaderCheck] = []

    hsts = h.get("Strict-Transport-Security")
    if not https:
        checks.append(HeaderCheck("HTTPS", resp.url, "fail", "site served over plain HTTP"))
    elif not hsts:
        checks.append(
            HeaderCheck(
                "Strict-Transport-Security",
                "missing",
                "fail",
                "add max-age=31536000; includeSubDomains",
            )
        )
    else:
        age = next(
            (
                int(p.split("=", 1)[1])
                for p in hsts.split(";")
                if p.strip().lower().startswith("max-age=") and p.split("=", 1)[1].strip().isdigit()
            ),
            0,
        )
        status = "ok" if age >= 15552000 else "warn"
        checks.append(
            HeaderCheck(
                "Strict-Transport-Security",
                hsts,
                status,
                "max-age ≥ 180 days" if status == "ok" else "max-age below 180 days",
            )
        )

    csp = h.get("Content-Security-Policy")
    if not csp:
        ro = h.get("Content-Security-Policy-Report-Only")
        checks.append(
            HeaderCheck(
                "Content-Security-Policy",
                ro or "missing",
                "warn" if ro else "fail",
                "report-only, not enforced" if ro else "no CSP: XSS has no second line of defence",
            )
        )
    else:
        weak = [w for w in ("'unsafe-inline'", "'unsafe-eval'", "*") if w in csp.split()]
        checks.append(
            HeaderCheck(
                "Content-Security-Policy",
                csp,
                "warn" if weak else "ok",
                f"contains {', '.join(weak)}" if weak else "present",
            )
        )

    xfo = h.get("X-Frame-Options", "")
    fa = csp and "frame-ancestors" in csp
    if fa or xfo.upper() in ("DENY", "SAMEORIGIN"):
        checks.append(
            HeaderCheck("Clickjacking", xfo or "CSP frame-ancestors", "ok", "framing restricted")
        )
    else:
        checks.append(
            HeaderCheck(
                "Clickjacking",
                xfo or "missing",
                "fail",
                "set CSP frame-ancestors or X-Frame-Options: SAMEORIGIN",
            )
        )

    xcto = h.get("X-Content-Type-Options", "")
    checks.append(
        HeaderCheck(
            "X-Content-Type-Options",
            xcto or "missing",
            "ok" if xcto.lower() == "nosniff" else "fail",
            "should be nosniff",
        )
    )

    rp = h.get("Referrer-Policy")
    weak_rp = {"unsafe-url", "no-referrer-when-downgrade"}
    checks.append(
        HeaderCheck(
            "Referrer-Policy",
            rp or "missing (browser default)",
            "warn" if (rp or "").lower() in weak_rp else ("ok" if rp else "info"),
            "strict-origin-when-cross-origin recommended",
        )
    )

    pp = h.get("Permissions-Policy")
    checks.append(
        HeaderCheck(
            "Permissions-Policy",
            pp or "missing",
            "ok" if pp else "info",
            "restricts camera, geolocation and other browser features",
        )
    )

    xxp = h.get("X-XSS-Protection")
    if xxp and not xxp.strip().startswith("0"):
        checks.append(
            HeaderCheck(
                "X-XSS-Protection",
                xxp,
                "info",
                "deprecated; modern guidance is to omit it or send 0",
            )
        )

    for name in ("Server", "X-Powered-By", "X-Generator", "X-Pingback"):
        v = h.get(name)
        if v:
            leaks = any(c.isdigit() for c in v) or name == "X-Pingback"
            checks.append(
                HeaderCheck(
                    name,
                    v,
                    "warn" if leaks else "info",
                    "discloses software/version" if leaks else "technology disclosed",
                )
            )

    if cors_probe is not None:
        acao = cors_probe.headers.get("Access-Control-Allow-Origin", "")
        acac = cors_probe.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        origin = cors_probe.request.headers.get("Origin", "")
        if acao and acao == origin:
            checks.append(
                HeaderCheck(
                    "CORS",
                    f"reflects {origin}",
                    "fail" if acac else "warn",
                    "arbitrary origin reflected" + (" with credentials" if acac else ""),
                )
            )
        elif acao == "*":
            checks.append(
                HeaderCheck(
                    "CORS", "*", "warn" if not acac else "fail", "any origin may read responses"
                )
            )
        else:
            checks.append(HeaderCheck("CORS", acao or "not set", "ok", "no permissive CORS"))

    for cookie in _cookies(resp) + list(extra_cookies or []):
        name = cookie.split("=", 1)[0].strip()
        attrs = {a.strip().split("=", 1)[0].lower() for a in cookie.split(";")[1:]}
        missing = [
            a
            for a, key in (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite"))
            if key not in attrs
        ]
        if https is False and "Secure" in missing:
            missing.remove("Secure")  # cannot apply over HTTP; the HTTPS failure already covers it
        checks.append(
            HeaderCheck(
                f"Cookie {name}",
                ", ".join(missing) + " missing" if missing else "HttpOnly; Secure; SameSite",
                "warn" if missing else "ok",
                "cookie attributes",
            )
        )
    return checks


# --------------------------------------------------------------------- WordPress


def wordpress_fingerprint(session: requests.Session, base_url: str, timeout: float = 10.0) -> dict:
    """Is it WordPress, and which core version? Runs the probes concurrently."""
    hints: list[versions.VersionHint] = []
    signals: list[str] = []

    def get(path: str) -> requests.Response | None:
        try:
            url = base_url + path if path.startswith("?") or not path else join(base_url, path)
            return session.get(url, timeout=timeout)
        except requests.RequestException:
            return None

    paths = [
        "",
        "?feed=rss2",
        "wp-links-opml.php",
        "wp-admin/install.php",
        "wp-admin/upgrade.php",
        "wp-json/",
        "wp-login.php",
        "xmlrpc.php",
    ]
    with cf.ThreadPoolExecutor(max_workers=len(paths)) as pool:
        responses = dict(zip(paths, pool.map(get, paths), strict=True))

    home = responses[""]
    if home is not None:
        html = home.text
        hints += versions.core_from_html(html)
        if "/wp-content/" in html or "/wp-includes/" in html:
            signals.append("wp-content/wp-includes paths in homepage")
        if 'rel="https://api.w.org/"' in home.headers.get("Link", ""):
            signals.append("REST API Link header")
    feed = responses["?feed=rss2"]
    if feed is not None and feed.ok and (h := versions.core_from_feed(feed.text)):
        hints.append(h)
    opml = responses["wp-links-opml.php"]
    if opml is not None and opml.ok and (h := versions.core_from_opml(opml.text)):
        hints.append(h)
    for page in ("wp-admin/install.php", "wp-admin/upgrade.php"):
        r = responses[page]
        if r is not None and r.ok and (h := versions.core_from_admin_page(r.text, page)):
            hints.append(h)
    wpjson = responses["wp-json/"]
    if wpjson is not None and wpjson.ok and '"namespaces"' in wpjson.text:
        signals.append("REST API at /wp-json/")
    login = responses["wp-login.php"]
    if login is not None and login.ok and "wp-submit" in login.text:
        signals.append("login form at /wp-login.php")
    xmlrpc = responses["xmlrpc.php"]
    if xmlrpc is not None and "XML-RPC server accepts POST requests only" in xmlrpc.text:
        signals.append("XML-RPC enabled at /xmlrpc.php")

    detected = sorted(
        {h.version for h in hints}, key=lambda v: [int(x) for x in v.split(".") if x.isdigit()]
    )
    return {
        "is_wordpress": bool(signals or hints),
        "signals": signals,
        "hints": [h.__dict__ for h in hints],
        "versions": detected,
        "_home": home,
        "_login": login,
    }


# ---------------------------------------------------------------------------- nmap


def parse_port_spec(spec: str) -> list[str]:
    """Turn a user port spec into nmap arguments. Raises ValueError on bad input."""
    spec = spec.strip().lower().replace(" ", "")
    if spec.startswith("top"):
        n = spec[3:]
        if not n.isdigit() or not 1 <= int(n) <= 65535:
            raise ValueError(f"bad port spec {spec!r}: expected {PORT_SPEC_HELP}")
        return ["--top-ports", n]
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        try:
            a, b = int(lo), int(hi or lo)
        except ValueError:
            raise ValueError(f"bad port spec {spec!r}: expected {PORT_SPEC_HELP}") from None
        if not (1 <= a <= b <= 65535):
            raise ValueError(f"bad port range {part!r}: ports are 1-65535, start ≤ end")
    return ["-p", spec]


def port_scan(
    address: str, spec: str = "1-1000", service_detection: bool = True, timeout: int = 900
) -> dict:
    """Run nmap. SYN scan when root, TCP connect scan otherwise."""
    if not shutil.which("nmap"):
        return {
            "error": "nmap is not installed (apt install nmap / brew install nmap)",
            "ports": [],
        }
    import nmap

    privileged = hasattr(os, "geteuid") and os.geteuid() == 0
    args = [
        "-sS" if privileged else "-sT",
        "-n",
        "-Pn",
        "-T4",
        "--max-retries",
        "2",
        *parse_port_spec(spec),
    ]
    if service_detection:
        args.append("-sV")
    if ":" in address:
        args.append("-6")
    scanner = nmap.PortScanner()
    try:
        scanner.scan(hosts=address, arguments=" ".join(args), timeout=timeout)
    except nmap.PortScannerTimeout:
        return {"error": f"nmap timed out after {timeout}s", "ports": [], "arguments": args}
    except nmap.PortScannerError as exc:
        return {"error": str(exc).strip(), "ports": [], "arguments": args}
    ports = []
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port, svc in sorted(scanner[host][proto].items()):
                if svc.get("state") == "open":
                    ports.append(
                        {
                            "Port": f"{port}/{proto}",
                            "Service": svc.get("name") or "unknown",
                            "Product": " ".join(
                                x
                                for x in (
                                    svc.get("product"),
                                    svc.get("version"),
                                    svc.get("extrainfo"),
                                )
                                if x
                            )
                            or "",
                        }
                    )
    return {
        "ports": ports,
        "arguments": args,
        "scan_type": "SYN" if privileged else "TCP connect (run as root for SYN scan)",
    }
