import json

import pytest
import requests
from fakewp import README, STYLE, FakeWordPress, Site

from wpspy import cli, recon, versions
from wpspy import wordlists as wl
from wpspy.http import join, normalize_base_url, parse_header, split_target

# ------------------------------------------------------------------------------ http


@pytest.mark.parametrize(
    "target,expected",
    [
        ("example.com", "https://example.com/"),
        ("EXAMPLE.com/Blog", "https://example.com/Blog/"),  # host lowercased, path case kept
        ("http://example.com:8080/wp", "http://example.com:8080/wp/"),
        ("https://example.com/", "https://example.com/"),
    ],
)
def test_normalize_base_url(target, expected):
    assert normalize_base_url(target, probe=False) == expected


def test_normalize_rejects_garbage():
    for bad in ("", "ftp://example.com", "http://"):
        with pytest.raises(ValueError):
            split_target(bad)


def test_join_keeps_subdirectory_and_trailing_slash():
    assert join("https://x.com/blog/", "wp-content", "plugins", "a/") == (
        "https://x.com/blog/wp-content/plugins/a/"
    )
    assert join("https://x.com/blog", "/wp-json/") == "https://x.com/blog/wp-json/"
    assert join("https://x.com/", "feed") == "https://x.com/feed"


def test_parse_header():
    assert parse_header("Cookie: a=b; c=d") == ("Cookie", "a=b; c=d")
    with pytest.raises(ValueError):
        parse_header("no-colon")


# -------------------------------------------------------------------------- versions


def test_core_versions():
    html = (
        '<meta name="generator" content="WordPress 6.4.2" />'
        '<script src="/wp-includes/js/x.js?ver=6.4.2"></script>'
        '<link href="/wp-content/plugins/foo/a.css?ver=9.9">'
    )
    hints = versions.core_from_html(html)
    assert [(h.version, h.source) for h in hints] == [
        ("6.4.2", "meta generator"),
        ("6.4.2", "core asset ?ver="),
    ]
    feed = "<generator>https://wordpress.org/?v=6.5</generator>"
    assert versions.core_from_feed(feed).version == "6.5"
    assert versions.core_from_opml('<!-- generator="WordPress/6.3.1" -->').version == "6.3.1"


def test_core_asset_content_hashes_are_not_versions():
    html = (
        '<script src="/wp-includes/js/dist/i18n.min.js?ver=1dfe7db3940c23ea9216"></script>'
        '<script src="/wp-includes/js/dist/x.min.js?ver=0c838873c424e941c437"></script>'
        '<script src="/wp-includes/js/wp-emoji-release.min.js?ver=7.2"></script>'
    )
    assert [h.version for h in versions.core_from_html(html)] == ["7.2"]


def test_install_page_ignores_plugin_assets():
    html = (
        '<link href="/wp-content/plugins/x/a.css?ver=1.0">'
        '<link href="/wp-admin/css/install.min.css?ver=6.1">'
    )
    assert versions.core_from_admin_page(html, "install.php").version == "6.1"
    assert versions.core_from_admin_page('<link href="/x.css?ver=1.0">', "install.php") is None


def test_plugin_readme_prefers_changelog_over_stable_tag():
    assert versions.plugin_from_readme(README).version == "5.3.1"
    assert versions.plugin_from_readme("Stable tag: 2.0\n").source == "readme stable tag"
    assert versions.plugin_from_readme("Stable tag: trunk\n") is None
    md = "== Changelog ==\n#### 3.1.0 - 2024-05-01\n* x\n#### 3.0.9\n"
    assert versions.plugin_from_readme(md).version == "3.1.0"


def test_standalone_changelog():
    hint = versions.plugin_from_changelog("== Changelog ==\n= 5.7.2 =\n* x\n= 5.7.1 =\n")
    assert (hint.version, hint.source) == ("5.7.2", "changelog.txt")


def test_theme_stylesheet():
    assert versions.theme_from_stylesheet(STYLE).version == "1.2"
    assert versions.theme_from_stylesheet("body{}") is None


# ------------------------------------------------------------------------- wordlists


@pytest.mark.parametrize(
    "line,slug",
    [
        ("wp-content/plugins/akismet/", "akismet"),
        ("wp-content/themes/astra", "astra"),
        ("/app/plugins/foo/readme.txt", "foo"),
        ("Contact-Form-7", "contact-form-7"),
        ("%c2%a1no-inventes", "%c2%a1no-inventes"),
        ("# comment", None),
        ("", None),
        ("../etc/passwd", None),
        ("bad slug", None),
    ],
)
def test_normalize_slug(line, slug):
    assert wl.normalize_slug(line) == slug


def test_wordlist_roundtrip(tmp_path):
    p = tmp_path / "sub" / "list.txt"
    n = wl.write_wordlist(["a", "b"], p, header="hello\nworld")
    assert n == 2
    assert p.read_text().startswith("# hello\n# world\n")
    (tmp_path / "v1.txt").write_text("wp-content/plugins/a/\nwp-content/plugins/a\nb\n")
    assert wl.read_wordlist(tmp_path / "v1.txt") == ["a", "b"]


def test_bundled_wordlists_are_valid():
    for (kind, size), path in wl.BUNDLED.items():
        slugs = wl.read_wordlist(path)
        assert len(slugs) >= 900, (kind, size)
        assert all(wl.SLUG_RE.match(s) for s in slugs)
    assert wl.resolve_wordlist("plugins", "top") == wl.BUNDLED[("plugins", "top-1000")]
    with pytest.raises(FileNotFoundError):
        wl.resolve_wordlist("plugins", "/nope/missing.txt")


def test_fetch_popular_dedupes_and_paginates(monkeypatch):
    pages = {
        1: {"info": {"pages": 3}, "plugins": [{"slug": "a"}, {"slug": "b"}]},
        2: {"info": {"pages": 3}, "plugins": [{"slug": "b"}, {"slug": "c"}]},  # ranking shifted
        3: {"info": {"pages": 3}, "plugins": [{"slug": "d"}]},
    }
    calls = []

    class Resp:
        def __init__(self, data):
            self.data = data

        def raise_for_status(self):
            pass

        def json(self):
            return self.data

    def fake_get(self, url, params=None, timeout=None):
        calls.append(params["request[page]"])
        return Resp(pages[params["request[page]"]])

    monkeypatch.setattr(requests.Session, "get", fake_get)
    assert wl.fetch_popular("plugins", 3, delay=0) == ["a", "b", "c"]
    assert calls == [1, 2]
    calls.clear()
    assert wl.fetch_popular("plugins", 50, delay=0) == ["a", "b", "c", "d"]
    assert calls == [1, 2, 3]  # stops at the last page instead of looping


def test_fetch_all_parses_svn_index(monkeypatch):
    html = (
        '<ul><li><a href="../">..</a></li><li><a href="akismet/">akismet/</a></li>'
        '<li><a href="%c2%a1x/">x</a></li><li><a href="http://subversion.apache.org/">x</a></li>'
        "</ul>"
    )

    class Resp:
        text = html

        def raise_for_status(self):
            pass

    monkeypatch.setattr(requests.Session, "get", lambda self, url, timeout=None: Resp())
    assert wl.fetch_all("plugins") == ["%c2%a1x", "akismet"]


# ----------------------------------------------------------------------------- recon


@pytest.mark.parametrize(
    "spec,args",
    [
        ("1-1000", ["-p", "1-1000"]),
        ("22,80,443", ["-p", "22,80,443"]),
        ("top100", ["--top-ports", "100"]),
    ],
)
def test_port_spec(spec, args):
    assert recon.parse_port_spec(spec) == args


@pytest.mark.parametrize("spec", ["0-10", "10-5", "abc", "1-70000", "top", "topx"])
def test_bad_port_spec(spec):
    with pytest.raises(ValueError):
        recon.parse_port_spec(spec)


def _response(url, headers, cookies=()):
    r = requests.Response()
    r.url = url
    r.status_code = 200
    r.headers.update(headers)

    class Raw:
        def __init__(self):
            self.headers = self

        def getlist(self, name):
            return list(cookies)

    r.raw = Raw()
    return r


def test_header_analysis_each_check_once():
    resp = _response(
        "https://x.com/",
        {"Server": "Apache/2.4.1", "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"},
        cookies=["a=1; Secure; HttpOnly; SameSite=Lax", "b=2; Path=/"],
    )
    cors = _response(
        "https://x.com/",
        {
            "Access-Control-Allow-Origin": "https://evil.invalid",
            "Access-Control-Allow-Credentials": "true",
        },
    )
    cors.request = requests.Request(
        "GET", "https://x.com/", headers={"Origin": "https://evil.invalid"}
    ).prepare()
    checks = {c.check: c for c in recon.analyze_headers(resp, cors)}
    names = [c.check for c in recon.analyze_headers(resp, cors)]
    assert len(names) == len(set(names))  # v1 printed the CORS/cookie rows 5 times
    assert checks["Strict-Transport-Security"].status == "fail"
    assert checks["Clickjacking"].status == "ok"
    assert checks["Server"].status == "warn"
    assert checks["CORS"].status == "fail"
    assert checks["Cookie a"].status == "ok"
    assert checks["Cookie b"].status == "warn"
    assert "X-XSS-Protection" not in checks


def test_plain_http_is_flagged():
    checks = recon.analyze_headers(_response("http://x.com/", {}))
    assert checks[0].check == "HTTPS" and checks[0].status == "fail"


def test_wordpress_fingerprint_against_fake_site():
    with FakeWordPress(Site()) as wp:
        fp = recon.wordpress_fingerprint(requests.Session(), wp.url, timeout=5)
    assert fp["is_wordpress"]
    assert fp["versions"] == ["6.4.2"]


# ------------------------------------------------------------------------------- cli


def test_cli_plugins_end_to_end(tmp_path, capsys):
    site = Site(plugins={"akismet": {"readme.txt": README}})
    words = tmp_path / "w.txt"
    words.write_text("wp-content/plugins/akismet/\njetpack\n")
    out = tmp_path / "out.json"
    with FakeWordPress(site) as wp:
        code = cli.main(["plugins", wp.url, "-w", str(words), "-o", str(out), "--retries", "0"])
    assert code == 0
    data = json.loads(out.read_text())
    assert [f["slug"] for f in data["findings"]] == ["akismet"]
    assert data["findings"][0]["version"] == "5.3.1"
    assert data["probed"] == 2


def test_cli_csv_and_yaml_export(tmp_path):
    site = Site(themes={"twentytwentyfour": {"style.css": STYLE}})
    with FakeWordPress(site) as wp:
        for name in ("t.csv", "t.yaml"):
            assert (
                cli.main(
                    [
                        "themes",
                        wp.url,
                        "-w",
                        "top",
                        "-t",
                        "20",
                        "--retries",
                        "0",
                        "-o",
                        str(tmp_path / name),
                    ]
                )
                == 0
            )
    assert "twentytwentyfour" in (tmp_path / "t.csv").read_text()
    assert "twentytwentyfour" in (tmp_path / "t.yaml").read_text()


def test_cli_errors_are_reported_not_raised(tmp_path):
    assert cli.main(["plugins", "http://127.0.0.1:9/", "-w", str(tmp_path / "missing")]) == 2
    assert cli.main(["recon", "example.invalid", "--ports", "99999"]) == 2
