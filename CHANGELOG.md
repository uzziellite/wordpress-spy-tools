# Changelog

## 2.0.0 (2026-12-17)

A full modernisation after two years without maintenance. **This release breaks the
command line**: see "Migrating from v1" in the README.

### Changed
- The four scripts became one installable package with a `wpspy` command and the
  subcommands `recon`, `plugins`, `themes` and `wordlist`. Packaging moved to
  `pyproject.toml`; `requirements.txt` is gone.
- `domain_scanner.py` was interactive only. `wpspy recon` takes arguments and can export JSON/CSV/YAML.
- `plugins.py` and `themes.py` (about 90% duplicated) now share one enumeration engine.
- Wordlists moved to `src/wpspy/wordlists/` and store bare slugs. They were regenerated
  in December 2026: 138k plugins and 32k themes, up from 55k and 28k. v1-format files still load.
- The four `wordlist_creation` scripts became `wpspy wordlist`.
- Output uses rich throughout. Dependencies dropped: tqdm, tabulate, termcolor,
  beautifulsoup4, the dummy `bs4` package, `six`, `python-dateutil`.

### Added
- Soft-404 calibration: sites that answer 200/403/301 for missing paths no longer
  report every wordlist entry as installed. Each probe type has its own baseline, and
  the page `<title>` is compared too.
- Passive detection from homepage references and REST API namespaces (`-m passive|mixed|aggressive`).
- Theme version detection from the `style.css` header. v1 had no theme versions.
- Plugin versions come from the newest changelog entry, falling back to `changelog.txt`,
  then the Stable tag, then asset `?ver=`. Each version carries its source and confidence.
- Hello Dolly (`hello.php`) detection, automatic custom content-dir detection, and
  support for WordPress installed in a subdirectory.
- Recon: IPv6, CAA records, apex-domain DNS/WHOIS for `www.` hosts, TLS protocol, cipher,
  SANs and days to expiry, Referrer-Policy, Permissions-Policy, a CORS
  origin-reflection test, per-cookie checks including `wp-login.php` cookies,
  version-disclosure checks, WordPress detection signals, and core version from
  `wp-links-opml.php`.
- `--proxy`, repeatable `-H`, `-A`, exit codes, and a test suite (pytest + ruff).
- Standalone executables (PyInstaller) for Linux x86_64/arm64, macOS arm64/Intel and
  Windows, built and attached to GitHub releases by `.github/workflows/release.yml`
  when a `v*` tag is pushed. `packaging/build_exe.py` builds the same binary locally.

### Fixed
- URLs built with `urljoin` dropped subdirectories (`https://x.com/blog` lost `/blog`),
  and targets without a scheme failed.
- Header analysis printed the CORS and cookie rows five times each.
- `recon` crashed when given a URL instead of a bare domain.
- Header analysis always used `https://` with certificate checks off, whatever the target was.
- The cookie check read only one merged `Set-Cookie` header.
- The deep check sent `requests.head` with no timeout, headers, proxy or TLS setting.
  Version lookups also ignored `--no-verify-ssl` and the custom headers.
- `--headers` replaced the User-Agent instead of adding to it.
- `--export` did nothing unless `--output` was also given.
- The "Total URLs" summary counted only the hits.
- The table was cleared and redrawn on every hit, which garbled the progress bar.
- Ctrl-C handling relied on private `concurrent.futures` internals and `os._exit`.
  In `plugins.py` the executor it tried to clean up was never set.
- Every future was queued at once: about 138k futures for the full list.
- The WordPress core version could come from a plugin's `?ver=` or from the content
  hashes WordPress now uses (`?ver=0c83…` was read as version "0").
- The RSS feed check needed pretty permalinks; it now uses `?feed=rss2`.
- The TLS check had no timeout and probed the wrong port for `http://host:port` targets.
- The X-XSS-Protection header was recommended, though it is deprecated.
- nmap's `-sS` was used without root and without checking that nmap is installed. The
  tool now falls back to `-sT`, and bad port ranges are rejected before any scanning.
- `SchemeValidator` used `lru_cache` on a method, lowercased paths, and crashed on
  connection resets.
- Wordlist generator:
  - requests had no timeouts or retries;
  - duplicate slugs appeared when the popularity ranking shifted between pages;
  - output went to `./data` relative to the current directory;
  - a bare output filename crashed `os.makedirs('')`;
  - files were written non-atomically;
  - every API page requested the full plugin/theme details, which are never used.
- The full theme list rejected slugs that start with `_`.
