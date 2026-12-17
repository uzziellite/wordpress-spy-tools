"""Version extraction from WordPress core, plugin and theme artefacts.

Every function is pure (text in, value out) so it can be unit-tested without a network.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

VERSION = r"\d+(?:\.\d+){0,3}(?:[-.]?(?:alpha|beta|rc|RC)\d*)?"
# At least major.minor and not the start of a date (2024-01-31), for free-form changelogs.
DOTTED = r"\d+\.\d+(?:\.\d+){0,2}(?![\d/]|-\d)"


@dataclass(frozen=True)
class VersionHint:
    version: str
    source: str
    confidence: str  # "high" | "medium" | "low"


# ----------------------------------------------------------------------------- core

_META_GENERATOR = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']WordPress\s+(" + VERSION + r")",
    re.IGNORECASE,
)
_META_GENERATOR_REV = re.compile(
    r"<meta[^>]+content=[\"']WordPress\s+(" + VERSION + r")[^>]+name=[\"']generator[\"']",
    re.IGNORECASE,
)
_FEED_GENERATOR = re.compile(
    r"<generator>\s*https?://wordpress\.org/\?v=(" + VERSION + r")\s*</generator>", re.IGNORECASE
)
_ATOM_GENERATOR = re.compile(
    r"<generator[^>]*uri=[\"']https?://wordpress\.org/?[\"'][^>]*version=[\"'](" + VERSION + r")",
    re.IGNORECASE,
)
_OPML_GENERATOR = re.compile(r"generator=[\"']WordPress/(" + VERSION + r")", re.IGNORECASE)
# Only core assets: plugin/theme assets also carry ?ver= and would give false versions.
_CORE_ASSET = re.compile(
    r"/wp-(?:includes|admin)/[^\"'\s>]+?\.(?:css|js)\?(?:[^\"'\s>]*&(?:amp;)?)?ver=("
    + DOTTED
    + r")(?![\w.])",  # modern core uses content hashes (?ver=0c83…); skip those
    re.IGNORECASE,
)


def core_from_html(html: str) -> list[VersionHint]:
    hints: list[VersionHint] = []
    m = _META_GENERATOR.search(html) or _META_GENERATOR_REV.search(html)
    if m:
        hints.append(VersionHint(m.group(1), "meta generator", "high"))
    assets = _CORE_ASSET.findall(html)
    if assets:
        # The most common core asset version wins; a lone outlier is likely a cache-buster.
        best = max(set(assets), key=assets.count)
        hints.append(VersionHint(best, "core asset ?ver=", "medium"))
    return hints


def core_from_feed(xml: str) -> VersionHint | None:
    m = _FEED_GENERATOR.search(xml) or _ATOM_GENERATOR.search(xml)
    return VersionHint(m.group(1), "feed generator", "high") if m else None


def core_from_opml(xml: str) -> VersionHint | None:
    m = _OPML_GENERATOR.search(xml)
    return VersionHint(m.group(1), "wp-links-opml.php", "high") if m else None


def core_from_admin_page(html: str, page: str) -> VersionHint | None:
    """install.php / upgrade.php load admin CSS with ?ver=<core version>."""
    assets = _CORE_ASSET.findall(html)
    if not assets:
        return None
    best = max(set(assets), key=assets.count)
    return VersionHint(best, page, "medium")


# ------------------------------------------------------------------- plugins / themes

_STABLE_TAG = re.compile(r"^\s*Stable tag:\s*(" + VERSION + r")\s*$", re.IGNORECASE | re.MULTILINE)
_CHANGELOG = re.compile(r"^==\s*Changelog\s*==\s*$", re.IGNORECASE | re.MULTILINE)
_CHANGELOG_ENTRY = re.compile(
    r"^\s*(?:=+|#+|\*\*)\s*\[?(?:v(?:ersion)?\s*)?(" + DOTTED + r")", re.IGNORECASE | re.MULTILINE
)
_STYLE_VERSION = re.compile(
    r"^\s*\*?\s*Version:\s*(" + VERSION + r")", re.IGNORECASE | re.MULTILINE
)


def _vkey(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def plugin_from_readme(text: str) -> VersionHint | None:
    """Best guess at the installed plugin version from its readme.txt.

    The newest changelog entry is preferred: it ships with the installed code.
    "Stable tag" is a fallback only. It names the release wordpress.org serves and
    is often "trunk" or left stale by authors.
    """
    cl = _CHANGELOG.search(text)
    if cl:
        entries = _CHANGELOG_ENTRY.findall(text[cl.end() : cl.end() + 20000])
        if entries:
            return VersionHint(max(entries, key=_vkey), "readme changelog", "medium")
    m = _STABLE_TAG.search(text)
    if m:
        return VersionHint(m.group(1), "readme stable tag", "low")
    return None


def plugin_from_changelog(text: str, name: str = "changelog.txt") -> VersionHint | None:
    """Newest entry of a standalone changelog file."""
    entries = _CHANGELOG_ENTRY.findall(text[:20000])
    return VersionHint(max(entries, key=_vkey), name, "medium") if entries else None


def theme_from_stylesheet(css: str) -> VersionHint | None:
    head = css[:8192]  # the theme header is always at the top of style.css
    m = _STYLE_VERSION.search(head)
    return VersionHint(m.group(1), "style.css header", "high") if m else None


def asset_versions(html: str, content_path: str, kind: str) -> dict[str, list[str]]:
    """Map slug -> ``?ver=`` values seen on ``<content_path>/<kind>/<slug>/...`` assets."""
    pat = re.compile(
        re.escape(content_path.rstrip("/"))
        + "/"
        + kind
        + r"/([a-z0-9%._-]+)/[^\"'\s>]*?\?(?:[^\"'\s>]*&(?:amp;)?)?ver=("
        + VERSION
        + r")(?![\w.])",
        re.IGNORECASE,
    )
    found: dict[str, list[str]] = {}
    for slug, ver in pat.findall(html):
        found.setdefault(slug.lower(), []).append(ver)
    return found
