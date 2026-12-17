# wpspy: WordPress Spy Tools

A reconnaissance toolkit for WordPress security assessments. One command, four jobs:

| Command          | What it does |
|------------------|--------------|
| `wpspy recon`    | IP addresses, DNS records, WHOIS, TLS certificate, security-header grading, WordPress core version, open ports and services (nmap) |
| `wpspy plugins`  | Finds installed plugins, active **and** inactive, with version detection |
| `wpspy themes`   | Finds installed themes, active and inactive, with version detection |
| `wpspy wordlist` | Builds fresh plugin/theme wordlists from WordPress.org on demand |

> **Legal:** only scan systems you own or have explicit written permission to test.
> Unauthorised scanning is illegal in most countries. You are responsible for how you use this tool.

> **Upgrading from the 2024 scripts?** `domain_scanner.py`, `plugins.py`, `themes.py` and
> `wordlist_creation/*` have been replaced by the `wpspy` command. See
> [Migrating from v1](#migrating-from-v1) and [CHANGELOG.md](CHANGELOG.md).

## Download (no Python needed)

Standalone executables for Linux (x86_64, arm64), macOS (Apple silicon, Intel) and
Windows are attached to every [GitHub release](https://github.com/uzziellite/wordpress-spy-tools/releases).

```bash
# Linux / macOS: pick the file for your platform from the release page
curl -LO https://github.com/uzziellite/wordpress-spy-tools/releases/download/v2.0.0/wpspy-2.0.0-linux-x86_64
sha256sum -c <(curl -sL https://github.com/uzziellite/wordpress-spy-tools/releases/download/v2.0.0/wpspy-2.0.0-linux-x86_64.sha256)
chmod +x wpspy-2.0.0-linux-x86_64
./wpspy-2.0.0-linux-x86_64 --help
```

- **macOS:** the binaries are not signed. If Gatekeeper blocks one, run
  `xattr -d com.apple.quarantine wpspy-2.0.0-macos-*` once.
- **Windows:** run `wpspy-2.0.0-windows-x86_64.exe --help` from PowerShell or cmd.
  SmartScreen may warn about an unknown publisher.
- The executables include the bundled wordlists. `--update-bundled` is disabled in them;
  write fresh lists with `wpspy wordlist ... -o FILE` and pass them with `-w FILE`.
- The port scan in `wpspy recon` still needs `nmap` installed separately.

## Installation (from source)

Requires Python 3.10+. `nmap` is optional and only needed for the port scan in `wpspy recon`.

```bash
git clone https://github.com/uzziellite/wordpress-spy-tools.git
cd wordpress-spy-tools

python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install .                     # or `pip install -e '.[dev]'` for development

wpspy --help
```

To install it as a standalone command without managing a virtualenv: `pipx install .`

If you would rather not install anything, `python -m wpspy ...` works from a
virtualenv with the dependencies installed.

For port scanning, install nmap: `sudo apt install nmap`, `brew install nmap`, or
<https://nmap.org/download>.

## Usage

### Domain recon

```bash
wpspy recon example.com
wpspy recon https://example.com/blog --ports top100
wpspy recon example.com --no-ports --skip whois -o report.json
```

| Section    | Details |
|------------|---------|
| Target     | IPv4 and IPv6 addresses |
| DNS        | A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, for the host and for the apex domain when the host is `www.` |
| WHOIS      | Registrar, creation, update and expiry dates, name servers, DNSSEC |
| TLS        | Validity, protocol, cipher, subject, issuer, SANs, expiry and days left. Verification errors are reported instead of crashing. |
| WordPress  | Detection signals (REST API, login form, XML-RPC), core version from the meta generator, RSS feed, `wp-links-opml.php`, core asset `?ver=`, `install.php` and `upgrade.php`. Conflicting versions are flagged. |
| Headers    | HSTS, CSP, clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy, CORS (an active origin-reflection test), version disclosure (`Server`, `X-Powered-By`), and the flags on every cookie, including `wp-login.php` cookies |
| Ports      | nmap scan with service detection. SYN scan as root, TCP connect scan otherwise. |

| Option | Description |
|--------|-------------|
| `-p, --ports` | `1-1000` (default), `22,80,443`, `8000-8100`, or `top100` |
| `--no-ports` | skip nmap |
| `--no-service-detection` | skip `nmap -sV` (faster) |
| `--skip LIST` | skip sections: `dns,whois,tls,headers,wordpress` |

### Plugin and theme enumeration

```bash
wpspy plugins https://example.com
wpspy plugins example.com -w full -t 20 --deep -o plugins.json
wpspy themes  https://example.com/blog -m passive
wpspy plugins https://example.com -w ./my-list.txt --proxy http://127.0.0.1:8080
```

How a scan works:

1. **Passive.** The homepage is parsed for `wp-content/plugins/<slug>/` and
   `wp-content/themes/<slug>/` references, which finds active components with almost no
   requests. For plugins, REST API namespaces (`/wp-json/`) are collected as hints and
   confirmed with a probe.
2. **Calibration.** A few random slugs that cannot exist are requested first. Many sites
   answer `200` or `403` for *everything* (soft 404s, WAFs, catch-all rewrites), and v1
   reported every wordlist entry as "found" on those sites. Every probe type (folder,
   `readme.txt`, `style.css`) gets its own baseline, and responses that look like it are
   discarded.
3. **Aggressive.** Each wordlist slug is probed: plugins by folder, themes by `style.css`.
   Hello Dolly, which ships as a single `hello.php`, is handled too.
4. **Versions.**
   - Plugins: the newest `readme.txt` changelog entry, then `changelog.txt`, then the
     "Stable tag", then asset `?ver=` values.
   - Themes: the `Version:` header in `style.css`.
   - Every version is labelled with its source and confidence. Plugins that block
     `readme.txt` (Akismet does) show `unknown` instead of a guess.

The content directory is detected automatically, so sites that rename `wp-content` work.
WordPress installed in a subdirectory (`https://example.com/blog/`) also works.

| Option | Description |
|--------|-------------|
| `-w, --wordlist` | `top` (bundled top 1000, default), `full` (every slug ever published on WordPress.org), or a file path |
| `-t, --threads` | concurrent requests (default 10) |
| `-m, --mode` | `mixed` (default), `passive` (homepage only, a handful of requests), `aggressive` (wordlist only) |
| `-d, --deep` | plugins only: also probe `readme.txt` when the folder answers 404 (nginx `try_files` setups). Up to twice the requests. |
| `--no-version` | skip version detection |
| `--content-dir` | force the content path, e.g. `app` for Bedrock |

Press **Ctrl-C** at any time: the scan stops cleanly, prints what it found so far,
writes the export, and exits with status 130.

### Options shared by every scan

| Option | Description |
|--------|-------------|
| `--timeout SEC` | per-request timeout (default 10) |
| `--retries N` | retries on connection errors and 429/502/503/504, with backoff that honours `Retry-After` (default 2) |
| `-k, --insecure` | do not verify TLS certificates |
| `-A, --user-agent` | User-Agent (default: a current desktop browser) |
| `-H 'Name: value'` | extra header, repeatable. It is added to the defaults, so the User-Agent is kept. |
| `--proxy URL` | send traffic through Burp, ZAP or another proxy |
| `-o FILE` | export results. The format comes from the extension: `.json`, `.csv`, `.yaml` |
| `--format` | force the export format |
| `-v` | print request errors as they happen |
| `--log-file FILE` | write a log to a file (no log file is written by default) |

Exit codes: `0` success, `1` network failure, `2` bad input, `130` interrupted.

### Wordlists

Four wordlists ship with the package, in `src/wpspy/wordlists/`, one slug per line:

| File | Contents |
|------|----------|
| `plugins-top-1000.txt` | the 1,000 most popular plugins (`-w top`) |
| `plugins-full.txt` | every plugin slug ever published, including closed plugins (~138k, `-w full`) |
| `themes-top-1000.txt` | the 1,000 most popular themes |
| `themes-full.txt` | every theme slug ever published (~32k) |

The full lists come from the WordPress.org SVN index on purpose. Plugins that were
closed for security problems are often still installed on live sites.

Generate fresh lists on demand:

```bash
wpspy wordlist plugins --top 5000 -o plugins-5k.txt      # most popular 5,000
wpspy wordlist themes  --top 500 --browse updated -o t.txt  # recently updated themes
wpspy wordlist plugins --all -o all-plugins.txt          # everything (SVN index)

wpspy wordlist plugins --top 1000 --update-bundled       # refresh the bundled top list
wpspy wordlist themes  --all --update-bundled            # refresh the bundled full list
```

`--update-bundled` overwrites the lists inside the installed package. Run it from an
editable install (`pip install -e .`) to refresh the copies in this repository.

Use a generated list with `wpspy plugins TARGET -w plugins-5k.txt`. Custom lists can hold
bare slugs (`akismet`) or v1-style paths (`wp-content/plugins/akismet/`). Blank lines,
`# comments` and duplicates are ignored.

## Migrating from v1

| v1 | v2 |
|----|----|
| `pip install -r requirements.txt` | `pip install .` |
| `python3 domain_scanner.py` (interactive prompts) | `wpspy recon example.com [--ports 1-1000]` |
| `python3 plugins.py URL data/wp-plugins.fuzz.txt` | `wpspy plugins URL -w full` |
| `python3 plugins.py URL data/wp-plugins-top-1000-fuzz.txt` | `wpspy plugins URL` |
| `python3 themes.py URL data/wp-themes.fuzz.txt` | `wpspy themes URL -w full` |
| `--workers N` | `-t/--threads N` |
| `--no-verify-ssl` | `-k/--insecure` |
| `--headers '{"X": "y"}'` (replaced the User-Agent) | `-H 'X: y'` (repeatable, merged with the defaults) |
| `--export json --output f.json` | `-o f.json` |
| `--log-file` (on by default, `url_checker.log`) | `--log-file` (off by default) |
| `python3 wordlist_creation/fetch_top_plugins.py -n 1000 -o f.txt` | `wpspy wordlist plugins --top 1000 -o f.txt` |
| `python3 wordlist_creation/plugin_list_updater.py` | `wpspy wordlist plugins --all --update-bundled` |
| `data/*.txt` | `src/wpspy/wordlists/*.txt` (bare slugs; old files still load) |

## Development

```bash
pip install -e '.[dev]'
ruff check src tests
pytest
```

Build a standalone executable for your own OS and CPU (written to `dist/`):

```bash
pip install -e '.[exe]'
python packaging/build_exe.py
```

To publish a release, bump `__version__` in `src/wpspy/__init__.py`, add a
`## <version>` section to `CHANGELOG.md`, then push a matching tag:

```bash
git tag v2.0.0 && git push origin v2.0.0
```

The Release workflow runs the tests and checks that the tag matches the version. It then
builds the five executables with SHA-256 checksums and publishes them as a GitHub
release, using that version's CHANGELOG section as the release notes. Running the
workflow manually ("Run workflow" in the Actions tab) builds the executables as
downloadable artifacts without publishing a release.

The tests run against a fake WordPress server on localhost, so they need no network
access. To try the tool against a real WordPress, run one locally:

```bash
docker network create wp
docker run -d --name db --network wp -e MARIADB_ROOT_PASSWORD=r -e MARIADB_DATABASE=wp \
  -e MARIADB_USER=wp -e MARIADB_PASSWORD=wp mariadb:11
docker run -d --name wp --network wp -p 127.0.0.1:8088:80 -e WORDPRESS_DB_HOST=db \
  -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=wp -e WORDPRESS_DB_NAME=wp wordpress
# finish the installer at http://127.0.0.1:8088, then:
wpspy plugins 127.0.0.1:8088
```
