"""Plugin and theme enumeration: one engine serves both kinds.

A run has three steps:

1. **Passive**: fetch the homepage (and the REST index) and collect every
   ``<content>/plugins|themes/<slug>/`` reference. That finds active components
   with a handful of requests, and records any ``?ver=`` the assets carry.
2. **Calibration**: request a few slugs that cannot exist and record how the
   server answers. Sites that return 200/403 for everything (soft 404s, WAFs,
   catch-all rewrites) would otherwise report every wordlist entry as found.
3. **Aggressive**: probe each wordlist slug. Anything that answers like the
   calibration baseline is discarded. Hits get a version lookup (plugin
   readme.txt, theme style.css).
"""

from __future__ import annotations

import concurrent.futures as cf
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from urllib.parse import urlsplit

import requests

from . import versions
from .http import join

KINDS = ("plugins", "themes")
READ_LIMIT = 64 * 1024  # bytes read from each probe response for fingerprinting
# Plugins that ship as a single file in the plugins folder instead of a directory.
SINGLE_FILE_PLUGINS = {"hello-dolly": "hello.php"}
CORE_NAMESPACES = {"wp", "oembed", "wp-site-health", "wp-block-editor", "wp-abilities"}


@dataclass
class Fingerprint:
    status: int
    length: int
    location: str | None = None
    title: str | None = None  # <title> with the probed slug masked

    def matches(self, other: Fingerprint, tolerance: float = 0.05) -> bool:
        """True when ``other`` looks like the same "not found" page."""
        if self.status != other.status:
            return False
        if self.status in (301, 302, 303, 307, 308):
            return _redirect_shape(self.location) == _redirect_shape(other.location)
        if self.title != other.title:
            return False  # e.g. "Index of /…/akismet" vs "Page not found"
        if self.length == other.length:
            return True
        # Soft-404 pages often echo the requested path, so allow a little drift.
        slack = max(64, int(self.length * tolerance))
        return abs(self.length - other.length) <= slack


_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _title(text: str, slug: str) -> str | None:
    m = _TITLE_RE.search(text)
    if not m:
        return None
    return " ".join(m.group(1).replace(slug, "{slug}").split())[:200]


def _redirect_shape(location: str | None) -> str:
    """Location with the probed slug removed, so redirect targets can be compared."""
    if not location:
        return ""
    return re.sub(r"/(?:plugins|themes)/[^/?#]+", "/{slug}", location.split("?", 1)[0])


@dataclass
class Finding:
    slug: str
    kind: str
    url: str
    status: int | None
    detected_by: list[str] = field(default_factory=list)
    version: str | None = None
    version_source: str | None = None
    version_confidence: str | None = None
    response_time: float | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    target: str
    kind: str
    content_path: str
    mode: str
    findings: list[Finding] = field(default_factory=list)
    probed: int = 0
    errors: int = 0
    elapsed: float = 0.0
    calibration: list[Fingerprint] = field(default_factory=list)
    wildcard: bool = False
    interrupted: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d


class Enumerator:
    def __init__(
        self,
        session: requests.Session,
        base_url: str,
        kind: str,
        *,
        timeout: float = 10.0,
        threads: int = 10,
        content_path: str | None = None,
        deep: bool = False,
        detect_versions: bool = True,
        log: Callable[[str], None] | None = None,
    ) -> None:
        if kind not in KINDS:
            raise ValueError(f"kind must be one of {KINDS}")
        self.session = session
        self.base_url = base_url
        self.kind = kind
        self.timeout = timeout
        self.threads = max(1, threads)
        self.deep = deep
        self.detect_versions = detect_versions
        self.log = log or (lambda _msg: None)
        self.stop = threading.Event()
        self._content_path = content_path.strip("/") if content_path else None
        self._homepage: str | None = None
        self._asset_versions: dict[str, list[str]] = {}
        self._core_version: str | None = None
        self._baselines: dict[str, list[Fingerprint]] = {}
        self._calibration_lock = threading.Lock()
        self.rest_hints: set[str] = set()

    # ------------------------------------------------------------------ helpers

    def _get(
        self, url: str, *, redirects: bool = False, slug: str = ""
    ) -> tuple[Fingerprint, str, float]:
        start = time.monotonic()
        with self.session.get(
            url, timeout=self.timeout, allow_redirects=redirects, stream=True
        ) as resp:
            body = b""
            for chunk in resp.iter_content(8192):
                body += chunk
                if len(body) >= READ_LIMIT:
                    break
            text = body.decode(resp.encoding or "utf-8", errors="replace")
            location = resp.headers.get("Location")
            fp = Fingerprint(resp.status_code, len(body), location, _title(text, slug or "\0"))
        return fp, text, time.monotonic() - start

    @property
    def content_path(self) -> str:
        return self._content_path or "wp-content"

    def component_url(self, slug: str, file: str = "") -> str:
        """URL of a component folder (with trailing slash) or of a file inside it."""
        if not file:
            return join(self.base_url, self.content_path, self.kind, slug + "/")
        return join(self.base_url, self.content_path, self.kind, slug, file)

    # ------------------------------------------------------------------ passive

    def fetch_homepage(self) -> str:
        if self._homepage is None:
            try:
                resp = self.session.get(self.base_url, timeout=self.timeout)
                self._homepage = resp.text
            except requests.RequestException as exc:
                self.log(f"homepage request failed: {exc}")
                self._homepage = ""
        return self._homepage

    def detect_content_path(self) -> str:
        """Find the content directory; some sites rename or relocate wp-content."""
        if self._content_path:
            return self._content_path
        html = self.fetch_homepage()
        base = urlsplit(self.base_url)
        base_path = base.path.strip("/")
        candidates: dict[str, int] = {}
        pat = re.compile(
            r"(?:(?:https?:)?//([^/\"'\s]+))?(/[^\"'\s<>()]*?)/(?:plugins|themes)/[a-z0-9%._-]+/",
            re.IGNORECASE,
        )
        for host, path in pat.findall(html):
            if host and host.lower() != base.netloc.lower():
                continue  # assets on another host (CDN) tell us nothing about this server's path
            path = path.strip("/")
            if base_path and path.startswith(base_path + "/"):
                path = path[len(base_path) + 1 :]
            if path:
                candidates[path] = candidates.get(path, 0) + 1
        if candidates:
            self._content_path = max(candidates, key=candidates.get)
        return self.content_path

    def passive(self) -> dict[str, list[str]]:
        """Slugs referenced by the homepage, mapped to any ``?ver=`` values seen.

        For plugins, REST API namespaces are collected into ``self.rest_hints``:
        they often equal the plugin slug but need confirming with a probe.
        """
        html = self.fetch_homepage()
        # Match on the content dir name only, so absolute, relative and CDN URLs all count.
        content_name = self.content_path.rsplit("/", 1)[-1]
        pat = re.compile(
            re.escape(content_name) + "/" + self.kind + r"/([a-z0-9%._-]+)/", re.IGNORECASE
        )
        found: dict[str, list[str]] = {slug.lower(): [] for slug in pat.findall(html)}
        for slug, vers in versions.asset_versions(html, content_name, self.kind).items():
            found.setdefault(slug, []).extend(vers)
        core = versions.core_from_html(html)
        self._core_version = core[0].version if core else None
        self._asset_versions = {k: v for k, v in found.items() if v}

        self.rest_hints: set[str] = set()
        if self.kind == "plugins":
            try:
                resp = self.session.get(join(self.base_url, "wp-json/"), timeout=self.timeout)
                if resp.ok and "json" in resp.headers.get("Content-Type", ""):
                    for ns in resp.json().get("namespaces", []):
                        slug = str(ns).split("/", 1)[0].lower()
                        if slug and slug not in CORE_NAMESPACES and slug not in found:
                            self.rest_hints.add(slug)
            except (requests.RequestException, ValueError, AttributeError):
                pass
        return found

    # -------------------------------------------------------------- calibration
    #
    # A server answers differently for a missing folder, a missing .txt file and a
    # missing .php file (soft 404, canonical 301, 403...). Each probe type gets its
    # own baseline, keyed by the file probed ("" = the component folder itself).

    @property
    def primary_key(self) -> str:
        # Themes always ship style.css; plugins have no mandatory file, so probe the folder.
        return "style.css" if self.kind == "themes" else ""

    def _target(self, slug: str, key: str) -> str:
        if key == "":
            return self.component_url(slug)
        if key.startswith("single:"):  # a file directly in plugins/, e.g. hello.php
            return join(self.base_url, self.content_path, self.kind, slug + key[7:])
        return self.component_url(slug, key)

    def calibrate(self, key: str | None = None, samples: int = 3) -> list[Fingerprint]:
        key = self.primary_key if key is None else key
        prints: list[Fingerprint] = []
        for _ in range(samples):
            slug = "wpspy-" + secrets.token_hex(6)
            try:
                fp, _text, _t = self._get(self._target(slug, key), slug=slug)
                prints.append(fp)
            except requests.RequestException as exc:
                self.log(f"calibration request failed: {exc}")
        self._baselines[key] = prints
        return prints

    def _baseline(self, key: str) -> list[Fingerprint]:
        if key not in self._baselines:
            with self._calibration_lock:
                if key not in self._baselines:
                    self.calibrate(key, samples=2)
        return self._baselines[key]

    @property
    def wildcard(self) -> bool:
        """The server does not answer 404 for missing components."""
        return any(fp.status != 404 for fp in self._baselines.get(self.primary_key, []))

    def _is_miss(self, fp: Fingerprint, key: str) -> bool:
        if fp.status == 404:
            return True
        if fp.status in (400, 410, 414, 429) or fp.status >= 500:
            return True
        return any(b.matches(fp) for b in self._baseline(key))

    # ----------------------------------------------------------------- probing

    def probe(self, slug: str) -> Finding | None:
        """Probe one slug; returns a Finding or None. Raises on network errors."""
        if self.kind == "plugins" and slug in SINGLE_FILE_PLUGINS:
            name = SINGLE_FILE_PLUGINS[slug]
            key, how = "single:" + name[name.rindex(".") :], name
            url = join(self.base_url, self.content_path, self.kind, name)
        else:
            key = self.primary_key
            how = "style.css" if self.kind == "themes" else "directory"
            url = self._target(slug, key)
        fp, _text, rt = self._get(url, slug=slug)
        if self._is_miss(fp, key) and self.kind == "plugins" and self.deep and key == "":
            # nginx `try_files` setups answer 404 for directories without an index file.
            key, how = "readme.txt", "readme.txt"
            url = self._target(slug, key)
            fp, _text, rt = self._get(url, slug=slug)
        if self._is_miss(fp, key):
            return None
        return Finding(slug, self.kind, url, fp.status, [how], response_time=round(rt, 3))

    def add_version(self, finding: Finding) -> None:
        hint: versions.VersionHint | None = None
        try:
            if self.kind == "themes":
                fp, text, _ = self._get(
                    self.component_url(finding.slug, "style.css"), slug=finding.slug
                )
                if fp.status == 200 and not self._is_miss(fp, "style.css"):
                    hint = versions.theme_from_stylesheet(text)
            else:
                for name in (
                    "readme.txt",
                    "README.txt",
                    "readme.md",
                    "changelog.txt",
                    "CHANGELOG.md",
                ):
                    if finding.slug in SINGLE_FILE_PLUGINS:
                        break
                    fp, text, _ = self._get(
                        self.component_url(finding.slug, name), slug=finding.slug
                    )
                    if fp.status == 200 and not self._is_miss(fp, name):
                        if name.lower().startswith("changelog"):
                            hint = versions.plugin_from_changelog(text, name)
                        else:
                            hint = versions.plugin_from_readme(text)
                        if hint:
                            break
        except requests.RequestException as exc:
            self.log(f"version lookup failed for {finding.slug}: {exc}")
        if hint is None:
            # WordPress appends the core version to assets enqueued without one: ignore it.
            seen = [
                v for v in self._asset_versions.get(finding.slug, []) if v != self._core_version
            ]
            if seen:
                hint = versions.VersionHint(max(set(seen), key=seen.count), "asset ?ver=", "low")
        if hint:
            finding.version = hint.version
            finding.version_source = hint.source
            finding.version_confidence = hint.confidence

    # --------------------------------------------------------------------- run

    def run(
        self,
        slugs: Iterable[str],
        *,
        mode: str = "mixed",
        on_progress: Callable[[int], None] | None = None,
        on_finding: Callable[[Finding], None] | None = None,
    ) -> ScanResult:
        if mode not in ("passive", "aggressive", "mixed"):
            raise ValueError("mode must be passive, aggressive or mixed")
        start = time.monotonic()
        self.detect_content_path()
        result = ScanResult(self.base_url, self.kind, self.content_path, mode)
        found: dict[str, Finding] = {}
        lock = threading.Lock()

        def record(f: Finding) -> None:
            with lock:
                if f.slug in found:
                    for d in f.detected_by:
                        if d not in found[f.slug].detected_by:
                            found[f.slug].detected_by.append(d)
                    return
                found[f.slug] = f
            if on_finding:
                on_finding(f)

        to_probe: dict[str, str] = {}  # slug -> how it was suggested
        if mode in ("passive", "mixed"):
            for slug in self.passive():
                record(
                    Finding(slug, self.kind, self.component_url(slug), None, ["homepage reference"])
                )
            to_probe.update(dict.fromkeys(sorted(self.rest_hints), "rest namespace"))
        if mode != "passive":
            for slug in slugs:
                to_probe.setdefault(slug, "wordlist")

        if to_probe:
            result.calibration = self.calibrate()
            result.wildcard = self.wildcard

        pool = cf.ThreadPoolExecutor(max_workers=self.threads, thread_name_prefix="wpspy")
        window = self.threads * 4  # bounded in-flight futures, even for 100k-entry wordlists
        pending: set[cf.Future] = set()
        items = iter(to_probe.items())
        try:
            while True:
                while len(pending) < window and not self.stop.is_set():
                    nxt = next(items, None)
                    if nxt is None:
                        break
                    pending.add(pool.submit(self._safe_probe, *nxt))
                if not pending:
                    break
                done, pending = cf.wait(pending, return_when=cf.FIRST_COMPLETED)
                for fut in done:
                    finding, error = fut.result()
                    result.probed += 1
                    if error:
                        result.errors += 1
                    elif finding:
                        record(finding)
                    if on_progress:
                        on_progress(1)
        except KeyboardInterrupt:
            self.stop.set()
            result.interrupted = True
        finally:
            pool.shutdown(wait=not self.stop.is_set(), cancel_futures=True)

        if self.detect_versions and not result.interrupted:
            with cf.ThreadPoolExecutor(max_workers=self.threads) as vpool:
                list(vpool.map(self.add_version, found.values()))

        result.findings = sorted(found.values(), key=lambda f: f.slug)
        result.elapsed = round(time.monotonic() - start, 2)
        return result

    def _safe_probe(self, slug: str, source: str) -> tuple[Finding | None, str | None]:
        if self.stop.is_set():
            return None, None
        try:
            finding = self.probe(slug)
            if finding and source != "wordlist":
                finding.detected_by.insert(0, source)
            return finding, None
        except requests.RequestException as exc:
            self.log(f"{slug}: {exc}")
            return None, str(exc)
