"""Bundled wordlists and the on-demand generator that refreshes them from WordPress.org."""

from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable
from html.parser import HTMLParser
from pathlib import Path

import requests

from ..http import TOOL_USER_AGENT

KINDS = ("plugins", "themes")
BUNDLED_DIR = Path(__file__).resolve().parent
BUNDLED = {
    (kind, size): BUNDLED_DIR / f"{kind}-{size}.txt"
    for kind in KINDS
    for size in ("top-1000", "full")
}

# WordPress slugs are lowercase; the SVN listing keeps non-ASCII slugs percent-encoded.
SLUG_RE = re.compile(r"^[a-z0-9%_][a-z0-9%._-]*$")
_PREFIX_RE = re.compile(r"^/?(?:[\w.-]+/)*?(?:plugins|themes)/", re.IGNORECASE)

API = {
    "plugins": "https://api.wordpress.org/plugins/info/1.2/",
    "themes": "https://api.wordpress.org/themes/info/1.2/",
}
SVN = {
    "plugins": "https://plugins.svn.wordpress.org/",
    "themes": "https://themes.svn.wordpress.org/",
}
API_PAGE_SIZE = 250  # the API silently caps per_page at 250


def normalize_slug(line: str) -> str | None:
    """Turn a wordlist line into a bare slug.

    Accepts the v1 format (``wp-content/plugins/akismet/``) as well as bare slugs,
    so older or third-party wordlists keep working. Returns None for blanks,
    comments and anything that is not a valid slug.
    """
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    s = _PREFIX_RE.sub("", s).strip("/").lower()
    s = s.split("/", 1)[0]
    return s if SLUG_RE.match(s) else None


def read_wordlist(path: str | Path) -> list[str]:
    """Read slugs from a file, de-duplicated with order kept."""
    seen: dict[str, None] = {}
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            slug = normalize_slug(line)
            if slug:
                seen.setdefault(slug, None)
    return list(seen)


def resolve_wordlist(kind: str, spec: str) -> Path:
    """Map ``top`` / ``full`` to a bundled list; any other value is a file path."""
    aliases = {"top": "top-1000", "top-1000": "top-1000", "full": "full", "all": "full"}
    if spec in aliases:
        return BUNDLED[(kind, aliases[spec])]
    path = Path(spec).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"wordlist not found: {path}")
    return path


def write_wordlist(slugs: Iterable[str], path: str | Path, header: str | None = None) -> int:
    """Write slugs atomically, one per line. Returns the number written."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    count = 0
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        if header:
            for line in header.splitlines():
                fh.write(f"# {line}\n")
        for slug in slugs:
            fh.write(slug + "\n")
            count += 1
    tmp.replace(path)
    return count


# --------------------------------------------------------------------------- generator


def _session(timeout: float) -> requests.Session:
    from ..http import HttpOptions, build_session

    return build_session(HttpOptions(timeout=timeout, retries=4, user_agent=TOOL_USER_AGENT))


ProgressFn = Callable[[int, int | None], None]


def fetch_popular(
    kind: str,
    limit: int,
    *,
    browse: str = "popular",
    timeout: float = 30.0,
    delay: float = 0.3,
    progress: ProgressFn | None = None,
) -> list[str]:
    """Fetch the ``limit`` most popular slugs from the WordPress.org API.

    Results are de-duplicated: the ranking can shift between page requests,
    so the same slug may show up on two pages.
    """
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    if limit <= 0:
        raise ValueError("limit must be positive")
    session = _session(timeout)
    action = "query_plugins" if kind == "plugins" else "query_themes"
    slugs: dict[str, None] = {}
    page, pages = 1, None
    while len(slugs) < limit and (pages is None or page <= pages):
        params = {
            "action": action,
            "request[browse]": browse,
            "request[page]": page,
            "request[per_page]": API_PAGE_SIZE,
        }
        # Ask only for what we need: the default payload is several MB per page.
        for f in (
            "description",
            "sections",
            "versions",
            "screenshots",
            "banners",
            "icons",
            "reviews",
            "tags",
            "contributors",
            "compatibility",
            "ratings",
        ):
            params[f"request[fields][{f}]"] = 0
        resp = session.get(API[kind], params=params, timeout=timeout)
        resp.raise_for_status()
        data = resp.json()
        items = data.get(kind) or []
        pages = (data.get("info") or {}).get("pages") or page
        if not items:
            break
        for item in items:
            slug = normalize_slug(str(item.get("slug", "")))
            if slug:
                slugs.setdefault(slug, None)
        if progress:
            progress(min(len(slugs), limit), limit)
        page += 1
        if delay:
            time.sleep(delay)
    return list(slugs)[:limit]


class _AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):  # noqa: ANN001 - HTMLParser signature
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)


def fetch_all(
    kind: str, *, timeout: float = 120.0, progress: ProgressFn | None = None
) -> list[str]:
    """Every slug ever published, from the WordPress.org SVN index.

    This includes closed and removed plugins/themes, which matters for security
    work: abandoned code is often still installed on live sites.
    """
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    session = _session(timeout)
    resp = session.get(SVN[kind], timeout=timeout)
    resp.raise_for_status()
    parser = _AnchorParser()
    parser.feed(resp.text)
    slugs: dict[str, None] = {}
    for href in parser.hrefs:
        if href.startswith(("..", "/", "http:", "https:")) or not href.endswith("/"):
            continue
        slug = normalize_slug(href)
        if slug:
            slugs.setdefault(slug, None)
    if progress:
        progress(len(slugs), len(slugs))
    return sorted(slugs)
