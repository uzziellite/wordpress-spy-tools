import pytest
from fakewp import README, STYLE, FakeWordPress, Site

from wpspy.enumerate import Enumerator, Fingerprint
from wpspy.http import HttpOptions, build_session

WORDLIST = ["contact-form-7", "akismet", "elementor", "jetpack", "hello-dolly"]


def scan(site: Site, kind="plugins", slugs=WORDLIST, mode="mixed", **kw):
    with FakeWordPress(site) as wp:
        session = build_session(HttpOptions(timeout=5, retries=0))
        eng = Enumerator(session, wp.url, kind, timeout=5, threads=4, **kw)
        return eng.run(slugs, mode=mode)


def slugs_of(result):
    return [f.slug for f in result.findings]


def test_finds_plugins_with_versions():
    site = Site(plugins={"akismet": {"readme.txt": README}, "jetpack": {}})
    r = scan(site)
    assert slugs_of(r) == ["akismet", "jetpack"]
    ak = r.findings[0]
    assert ak.status == 403
    assert (ak.version, ak.version_source) == ("5.3.1", "readme changelog")
    assert r.findings[1].version is None
    assert r.probed == len(WORDLIST) + 0  # akismet REST hint is merged into the wordlist probe
    assert not r.wildcard


def test_soft_404_site_does_not_report_everything():
    site = Site(plugins={"akismet": {"readme.txt": README}}, soft404=True)
    r = scan(site)
    assert r.wildcard
    assert slugs_of(r) == ["akismet"]


def test_subdirectory_install_and_custom_content_dir():
    site = Site(
        prefix="/blog",
        content="app",
        plugins={"jetpack": {}},
        homepage_refs=["plugins/elementor/css/x.css?ver=3.20.1"],
    )
    r = scan(site)
    assert r.content_path == "app"
    found = {f.slug: f for f in r.findings}
    assert set(found) == {"elementor", "jetpack"}
    assert "homepage reference" in found["elementor"].detected_by
    assert found["elementor"].version == "3.20.1"
    assert found["elementor"].version_confidence == "low"


def test_core_version_on_assets_is_not_a_plugin_version():
    site = Site(homepage_refs=["plugins/hello-dolly/a.css?ver=6.4.2"])
    r = scan(site, slugs=[])
    assert slugs_of(r) == ["hello-dolly"]
    assert r.findings[0].version is None


def test_rest_namespace_hint_is_confirmed_by_probe():
    site = Site(plugins={"akismet": {}})
    with FakeWordPress(site) as wp:
        eng = Enumerator(build_session(HttpOptions(retries=0)), wp.url, "plugins", threads=2)
        r = eng.run([], mode="passive")
    assert slugs_of(r) == ["akismet"]
    assert r.findings[0].detected_by[0] == "rest namespace"


def test_deep_check_finds_plugins_whose_folder_404s():
    # nginx try_files: plugin folders without index.php answer 404
    site = Site(plugins={"akismet": {"readme.txt": README}})
    with FakeWordPress(site) as wp:
        wp.server.RequestHandlerClass.do_GET_orig = wp.server.RequestHandlerClass.do_GET

        def do_get(self):
            if self.path.endswith("/akismet/"):
                return self._send(404, "nope")
            return self.do_GET_orig()

        wp.server.RequestHandlerClass.do_GET = do_get
        sess = build_session(HttpOptions(retries=0))
        shallow = Enumerator(sess, wp.url, "plugins").run(["akismet"], mode="aggressive")
        deep = Enumerator(sess, wp.url, "plugins", deep=True).run(["akismet"], mode="aggressive")
    assert slugs_of(shallow) == []
    assert slugs_of(deep) == ["akismet"]
    assert deep.findings[0].detected_by == ["readme.txt"]


def test_single_file_hello_dolly():
    site = Site(plugins={"hello.php": {}}, forbid_dirs=False)
    with FakeWordPress(site) as wp:
        Handler = wp.server.RequestHandlerClass
        orig = Handler.do_GET

        def do_get(self):
            if self.path.endswith("/plugins/hello.php"):
                return self._send(200, "")
            return orig(self)

        Handler.do_GET = do_get
        r = Enumerator(build_session(HttpOptions(retries=0)), wp.url, "plugins").run(
            ["hello-dolly", "akismet"], mode="aggressive"
        )
    assert slugs_of(r) == ["hello-dolly"]
    assert r.findings[0].detected_by == ["hello.php"]


def test_themes_use_style_css():
    site = Site(themes={"twentytwentyfour": {"style.css": STYLE}, "astra": {}})
    r = scan(site, kind="themes", slugs=["twentytwentyfour", "astra", "divi"])
    # astra has no style.css here, so it is not a real theme folder
    assert slugs_of(r) == ["twentytwentyfour"]
    assert r.findings[0].version == "1.2"
    assert r.findings[0].version_confidence == "high"


@pytest.mark.parametrize(
    "a,b,same",
    [
        (Fingerprint(200, 1000), Fingerprint(200, 1030), True),
        (Fingerprint(200, 1000), Fingerprint(200, 3000), False),
        (Fingerprint(200, 1000), Fingerprint(403, 1000), False),
        (
            Fingerprint(302, 0, "https://x/wp-content/plugins/aaa/"),
            Fingerprint(302, 0, "https://x/wp-content/plugins/bbb/"),
            True,
        ),
        (Fingerprint(302, 0, "https://x/"), Fingerprint(302, 0, "https://x/login"), False),
        # truncated bodies share a length; the title tells them apart
        (
            Fingerprint(200, 65536, title="Page not found"),
            Fingerprint(200, 65536, title="Index of /p/{slug}"),
            False,
        ),
        (
            Fingerprint(200, 900, title="{slug} - not found"),
            Fingerprint(200, 905, title="{slug} - not found"),
            True,
        ),
    ],
)
def test_fingerprint_matching(a, b, same):
    assert a.matches(b) is same


def test_deep_check_uses_its_own_baseline():
    # Real WordPress 7.2 + Apache: missing folders give a soft-404 200, missing
    # readme.txt gives a canonical 301 to ".../readme.txt/". v2.0 betas reported
    # every slug as found because readme probes were compared to the folder baseline.
    site = Site(plugins={"akismet": {"readme.txt": README}}, soft404=True)
    with FakeWordPress(site) as wp:
        Handler = wp.server.RequestHandlerClass
        orig = Handler.do_GET

        def do_get(self):
            if self.path.endswith(".txt") and "/akismet/" not in self.path:
                return self._send(301, "", headers={"Location": self.path + "/"})
            return orig(self)

        Handler.do_GET = do_get
        sess = build_session(HttpOptions(retries=0))
        r = Enumerator(sess, wp.url, "plugins", deep=True).run(WORDLIST, mode="aggressive")
    assert slugs_of(r) == ["akismet"]
