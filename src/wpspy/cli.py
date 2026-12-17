"""``wpspy`` command-line interface."""

from __future__ import annotations

import argparse
import logging
import sys
import time
from pathlib import Path

import requests
from rich import box
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.table import Table
from rich.text import Text

from . import __version__
from . import wordlists as wl
from .http import HttpOptions, build_session, normalize_base_url, parse_header, split_target

console = Console()
log = logging.getLogger("wpspy")

DISCLAIMER = "Only scan systems you own or have written permission to test."
STATUS_STYLE = {"ok": "green", "info": "cyan", "warn": "yellow", "fail": "bold red"}


# --------------------------------------------------------------------------- parser


def _http_parent() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    g = p.add_argument_group("HTTP options")
    g.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        metavar="SEC",
        help="per-request timeout in seconds (default: 10)",
    )
    g.add_argument(
        "--retries",
        type=int,
        default=2,
        help="retries for connection errors and 429/502/503/504 (default: 2)",
    )
    g.add_argument("-k", "--insecure", action="store_true", help="do not verify TLS certificates")
    g.add_argument(
        "-A",
        "--user-agent",
        default=None,
        help="User-Agent header (default: a current desktop browser)",
    )
    g.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        metavar="'NAME: VALUE'",
        help="extra request header, repeatable (e.g. -H 'Cookie: a=b')",
    )
    g.add_argument("--proxy", help="HTTP(S) proxy, e.g. http://127.0.0.1:8080 for Burp")
    o = p.add_argument_group("output options")
    o.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="export results; format from extension (.json, .csv, .yaml)",
    )
    o.add_argument(
        "--format",
        choices=("json", "csv", "yaml"),
        help="export format when the extension does not say",
    )
    o.add_argument(
        "-v", "--verbose", action="store_true", help="show request errors as they happen"
    )
    o.add_argument("--log-file", metavar="FILE", help="write a debug log to FILE")
    return p


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wpspy",
        description="WordPress reconnaissance toolkit. " + DISCLAIMER,
    )
    parser.add_argument("--version", action="version", version=f"wpspy {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    http = _http_parent()

    r = sub.add_parser(
        "recon",
        parents=[http],
        help="domain recon: DNS, WHOIS, TLS, headers, WordPress version, open ports",
        description="Gather information about a domain hosting WordPress.",
    )
    r.add_argument("target", help="domain or URL, e.g. example.com or https://example.com/blog")
    r.add_argument(
        "-p",
        "--ports",
        default="1-1000",
        help="ports for nmap: 1-1000 (default), 22,80,443, or top100",
    )
    r.add_argument("--no-ports", action="store_true", help="skip the nmap port scan")
    r.add_argument(
        "--no-service-detection", action="store_true", help="skip nmap -sV (faster, fewer details)"
    )
    r.add_argument(
        "--skip",
        default="",
        metavar="LIST",
        help="comma list of sections to skip: dns,whois,tls,headers,wordpress",
    )
    r.set_defaults(func=cmd_recon)

    for kind in wl.KINDS:
        s = sub.add_parser(
            kind,
            parents=[http],
            help=f"enumerate installed {kind}",
            description=f"Find {kind} installed on a WordPress site, active or not.",
        )
        s.add_argument("target", help="site URL or domain (subdirectory installs are supported)")
        s.add_argument(
            "-w",
            "--wordlist",
            default="top",
            metavar="LIST",
            help="'top' (bundled top 1000, default), 'full' (every slug on "
            "wordpress.org), or a path to your own list",
        )
        s.add_argument(
            "-t", "--threads", type=int, default=10, help="concurrent requests (default: 10)"
        )
        s.add_argument(
            "-m",
            "--mode",
            choices=("mixed", "passive", "aggressive"),
            default="mixed",
            help="passive: homepage only; aggressive: wordlist only; mixed (default): both",
        )
        if kind == "plugins":
            s.add_argument(
                "-d",
                "--deep",
                action="store_true",
                help="also probe readme.txt when the folder 404s (nginx); doubles requests",
            )
        s.add_argument("--no-version", action="store_true", help="skip version detection")
        s.add_argument(
            "--content-dir",
            metavar="PATH",
            help="custom wp-content path, e.g. 'app' (auto-detected by default)",
        )
        s.set_defaults(func=cmd_enumerate, kind=kind)

    g = sub.add_parser(
        "wordlist",
        help="generate or refresh plugin/theme wordlists",
        description="Build wordlists from the WordPress.org API and SVN index.",
    )
    g.add_argument("kind", choices=wl.KINDS)
    size = g.add_mutually_exclusive_group(required=True)
    size.add_argument("--top", type=int, metavar="N", help="the N most popular slugs (API)")
    size.add_argument(
        "--all",
        action="store_true",
        help="every slug ever published, including closed ones (SVN index)",
    )
    g.add_argument(
        "--browse",
        choices=("popular", "new", "updated", "top-rated"),
        default="popular",
        help="ranking used with --top (default: popular)",
    )
    dest = g.add_mutually_exclusive_group(required=True)
    dest.add_argument("-o", "--output", metavar="FILE", help="write the list to FILE")
    dest.add_argument(
        "--update-bundled",
        action="store_true",
        help="overwrite the bundled list (top-1000 or full) inside the package",
    )
    g.add_argument("--timeout", type=float, default=60.0, metavar="SEC")
    g.set_defaults(func=cmd_wordlist)
    return parser


# -------------------------------------------------------------------------- helpers


def _setup_logging(args: argparse.Namespace, progress_console: Console | None = None) -> None:
    log.setLevel(logging.DEBUG)
    log.handlers.clear()
    if getattr(args, "log_file", None):
        fh = logging.FileHandler(args.log_file, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        log.addHandler(fh)
    if getattr(args, "verbose", False):
        from rich.logging import RichHandler

        h = RichHandler(console=progress_console or console, show_path=False, show_time=False)
        h.setLevel(logging.INFO)
        log.addHandler(h)
    log.propagate = False


def _http_options(args: argparse.Namespace, pool: int = 10) -> HttpOptions:
    headers = dict(parse_header(h) for h in args.header)
    opts = HttpOptions(
        timeout=args.timeout,
        retries=args.retries,
        verify_tls=not args.insecure,
        extra_headers=headers,
        proxy=args.proxy,
        pool_size=pool,
    )
    if args.user_agent:
        opts.user_agent = args.user_agent
    return opts


def _export(args, data: dict, rows: list[dict]) -> None:
    if not args.output:
        return
    from .output import export, infer_format

    path = export(data, rows, args.output, infer_format(args.output, args.format))
    console.print(f"[green]Results written to {path}[/green]")


def _banner(title: str) -> None:
    console.print(f"[bold]wpspy {__version__}[/bold] · {title}")
    console.print(f"[dim]{DISCLAIMER}[/dim]\n")


def _kv_table(title: str, data: dict) -> Table:
    t = Table(title=title, box=box.ROUNDED, show_header=False, title_justify="left")
    t.add_column(style="bold cyan")
    t.add_column(overflow="fold")
    for k, v in data.items():
        if not k.startswith("_"):
            t.add_row(str(k), "—" if v in (None, "") else str(v))
    return t


# --------------------------------------------------------------------------- enumerate


def cmd_enumerate(args: argparse.Namespace) -> int:
    from .enumerate import Enumerator

    kind = args.kind
    _banner(f"{kind} enumeration")
    if args.threads < 1:
        raise SystemExit("--threads must be at least 1")
    wordlist_path = wl.resolve_wordlist(kind, args.wordlist)
    slugs = wl.read_wordlist(wordlist_path) if args.mode != "passive" else []
    base_url = normalize_base_url(args.target, timeout=min(args.timeout, 5))
    session = build_session(_http_options(args, pool=args.threads))

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        TextColumn("·"),
        TimeElapsedColumn(),
        TextColumn("eta"),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    )
    _setup_logging(args, progress.console)
    console.print(f"Target:   [cyan]{base_url}[/cyan]")
    console.print(
        f"Mode:     {args.mode}"
        + (f" · wordlist {wordlist_path.name} ({len(slugs):,} slugs)" if slugs else "")
    )

    def on_finding(f) -> None:
        where = ", ".join(f.detected_by)
        status = f" [{f.status}]" if f.status else ""
        progress.console.print(f"[green]+[/green] {f.slug}{status} [dim]({where})[/dim]")

    eng = Enumerator(
        session,
        base_url,
        kind,
        timeout=args.timeout,
        threads=args.threads,
        content_path=args.content_dir,
        deep=getattr(args, "deep", False),
        detect_versions=not args.no_version,
        log=log.info,
    )
    with progress:
        task = progress.add_task(f"Probing {kind}", total=len(slugs) or None)
        eng.detect_content_path()
        result = eng.run(
            slugs,
            mode=args.mode,
            on_finding=on_finding,
            on_progress=lambda n: progress.advance(task, n),
        )
    console.print(f"Content:  /{result.content_path}/{kind}/")
    if result.wildcard:
        sample = result.calibration[0]
        console.print(
            f"[yellow]Note:[/yellow] missing {kind} answer {sample.status} "
            "(not 404); results were filtered against that baseline."
        )

    table = Table(title=f"{kind.capitalize()} found", box=box.ROUNDED, title_justify="left")
    for col in ("Slug", "Status", "Version", "Version source", "Detected by"):
        table.add_column(col)
    for f in result.findings:
        ver = Text(f.version or "unknown", style="bold" if f.version else "dim")
        src = f"{f.version_source} ({f.version_confidence})" if f.version_source else ""
        table.add_row(f.slug, str(f.status or "—"), ver, src, ", ".join(f.detected_by))
    console.print()
    console.print(table if result.findings else f"[yellow]No {kind} found.[/yellow]")

    console.print(
        f"\n[bold]Summary:[/bold] {len(result.findings)} found · {result.probed:,} probed · "
        f"{result.errors:,} errors · {result.elapsed:.1f}s"
        + (" · [yellow]interrupted[/yellow]" if result.interrupted else "")
    )
    if result.errors and not args.verbose:
        console.print(
            "[dim]Re-run with -v to see request errors, or --log-file to keep them.[/dim]"
        )
    _export(args, result.to_dict(), [f.to_dict() for f in result.findings])
    return 130 if result.interrupted else 0


# ------------------------------------------------------------------------------ recon


def cmd_recon(args: argparse.Namespace) -> int:
    from . import recon

    _setup_logging(args)
    _banner("domain recon")
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    unknown = skip - {"dns", "whois", "tls", "headers", "wordpress"}
    if unknown:
        raise SystemExit(f"unknown --skip section(s): {', '.join(sorted(unknown))}")
    if not args.no_ports:
        recon.parse_port_spec(args.ports)  # fail fast on bad input, before any network work

    _scheme, host, port, _path = split_target(args.target)
    base_url = normalize_base_url(args.target, timeout=min(args.timeout, 5))
    report: dict = {"target": args.target, "url": base_url, "host": host}

    with console.status("Resolving host…"):
        try:
            addrs = recon.resolve_addresses(host)
        except (OSError, UnicodeError) as exc:  # gaierror is an OSError
            console.print(f"[red]Could not resolve {host}: {exc}[/red]")
            return 2
    report["addresses"] = addrs
    console.print(
        _kv_table(
            "Target",
            {"URL": base_url, "IPv4": ", ".join(addrs["ipv4"]), "IPv6": ", ".join(addrs["ipv6"])},
        )
    )

    if "dns" not in skip:
        with console.status("Querying DNS…"):
            rows = recon.dns_records(host, timeout=args.timeout)
        report["dns"] = rows
        t = Table(title="DNS records", box=box.ROUNDED, title_justify="left")
        for c in ("Name", "Type", "Value"):
            t.add_column(c, overflow="fold")
        for row in rows:
            t.add_row(row["Name"], row["Type"], row["Value"])
        console.print(t)

    if "whois" not in skip:
        with console.status("WHOIS lookup…"):
            report["whois"] = recon.whois_lookup(host, timeout=args.timeout)
        console.print(_kv_table("WHOIS", report["whois"]))

    if "tls" not in skip:
        # An explicit http://host:port has no TLS on that port; check 443 only when it is implied.
        tls_port = (port or 443) if base_url.startswith("https:") else (None if port else 443)
        if tls_port is None:
            report["tls"] = {"Skipped": f"target is plain HTTP on port {port}"}
        else:
            with console.status("Checking TLS…"):
                report["tls"] = recon.tls_info(host, tls_port, timeout=args.timeout)
        console.print(_kv_table("TLS certificate", report["tls"]))

    session = build_session(_http_options(args))
    wp = None
    if "wordpress" not in skip or "headers" not in skip:
        with console.status("Fingerprinting WordPress…"):
            wp = recon.wordpress_fingerprint(session, base_url, timeout=args.timeout)
    if "wordpress" not in skip and wp:
        report["wordpress"] = {k: v for k, v in wp.items() if not k.startswith("_")}
        t = Table(title="WordPress", box=box.ROUNDED, title_justify="left")
        t.add_column("Evidence")
        t.add_column("Version")
        t.add_column("Confidence")
        for h in wp["hints"]:
            t.add_row(h["source"], h["version"], h["confidence"])
        for s in wp["signals"]:
            t.add_row(s, "", "")
        verdict = (
            "[green]WordPress detected[/green]"
            if wp["is_wordpress"]
            else "[yellow]No WordPress signals found[/yellow]"
        )
        if len(wp["versions"]) > 1:
            verdict += f" · [yellow]conflicting versions: {', '.join(wp['versions'])}[/yellow]"
        elif wp["versions"]:
            verdict += f" · version [bold]{wp['versions'][0]}[/bold]"
        console.print(t)
        console.print(verdict + "\n")

    if "headers" not in skip and wp:
        home = wp["_home"]
        if home is None:
            console.print("[red]Homepage request failed; header analysis skipped.[/red]")
        else:
            try:
                cors = session.get(
                    base_url,
                    timeout=args.timeout,
                    headers={"Origin": "https://wpspy-cors-check.invalid"},
                )
            except requests.RequestException:
                cors = None
            login = wp["_login"]
            extra = recon._cookies(login) if login is not None else []
            checks = recon.analyze_headers(home, cors, extra)
            report["headers"] = [c.as_row() for c in checks]
            t = Table(title="Security headers", box=box.ROUNDED, title_justify="left")
            for c in ("Check", "Status", "Value", "Note"):
                t.add_column(c, overflow="fold")
            for c in checks:
                t.add_row(c.check, Text(c.status, style=STATUS_STYLE[c.status]), c.value, c.note)
            console.print(t)

    if not args.no_ports:
        addr = (addrs["ipv4"] or addrs["ipv6"] or [None])[0]
        with console.status(f"nmap scanning {addr} ({args.ports})… this can take minutes"):
            ps = recon.port_scan(addr, args.ports, service_detection=not args.no_service_detection)
        report["ports"] = ps
        if ps.get("error"):
            console.print(f"[red]Port scan: {ps['error']}[/red]")
        else:
            t = Table(
                title=f"Open ports on {addr} · {ps['scan_type']}",
                box=box.ROUNDED,
                title_justify="left",
            )
            for c in ("Port", "Service", "Product"):
                t.add_column(c)
            for p in ps["ports"]:
                t.add_row(p["Port"], p["Service"], p["Product"])
            console.print(t if ps["ports"] else "[yellow]No open ports found.[/yellow]")

    rows = report.get("headers", [])
    _export(args, report, rows)
    return 0


# --------------------------------------------------------------------------- wordlist


def cmd_wordlist(args: argparse.Namespace) -> int:
    kind = args.kind
    if args.top is not None and args.top <= 0:
        raise SystemExit("--top must be positive")
    if args.update_bundled:
        if getattr(sys, "frozen", False):
            raise SystemExit(
                "--update-bundled is not available in the standalone executable (its lists "
                "are read-only); write a list with -o FILE and pass it with -w FILE"
            )
        size = "full" if args.all else "top-1000"
        if args.top is not None and args.top != 1000:
            console.print(
                f"[yellow]Note: writing {args.top} slugs to the bundled "
                f"{kind}-top-1000.txt[/yellow]"
            )
        dest = wl.BUNDLED[(kind, size)]
    else:
        dest = Path(args.output)

    started = time.monotonic()
    with console.status(f"Fetching {kind} from WordPress.org…") as status:

        def progress(done, total):
            status.update(f"Fetching {kind} from WordPress.org… {done:,}/{total:,}")

        if args.all:
            slugs = wl.fetch_all(kind, timeout=max(args.timeout, 120), progress=progress)
            source = f"{wl.SVN[kind]} (every slug, including closed)"
        else:
            slugs = wl.fetch_popular(
                kind, args.top, browse=args.browse, timeout=args.timeout, progress=progress
            )
            source = f"{wl.API[kind]} browse={args.browse} top={args.top}"
    if not slugs:
        console.print("[red]WordPress.org returned no slugs; nothing written.[/red]")
        return 1
    header = (
        f"wpspy {kind} wordlist · {len(slugs)} slugs\nsource: {source}\n"
        f"generated: {time.strftime('%Y-%m-%d', time.gmtime())}"
    )
    n = wl.write_wordlist(slugs, dest, header=header)
    console.print(
        f"[green]Wrote {n:,} {kind} slugs to {dest}[/green] ({time.monotonic() - started:.1f}s)"
    )
    return 0


# ------------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args) or 0
    except KeyboardInterrupt:
        console.print("\n[dim]Interrupted.[/dim]")
        return 130
    except (ValueError, FileNotFoundError) as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 2
    except requests.RequestException as exc:
        console.print(f"[red]Network error:[/red] {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
