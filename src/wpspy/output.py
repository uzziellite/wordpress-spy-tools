"""Export helpers (JSON / CSV / YAML)."""

from __future__ import annotations

import csv
import json
from datetime import date, datetime
from pathlib import Path

FORMATS = ("json", "csv", "yaml")


def infer_format(path: str | Path, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    ext = Path(path).suffix.lower().lstrip(".")
    if ext == "yml":
        ext = "yaml"
    if ext not in FORMATS:
        raise ValueError(
            f"cannot infer export format from {path!r}; use --format {'/'.join(FORMATS)}"
        )
    return ext


def _default(o):
    if isinstance(o, (datetime, date)):
        return o.isoformat()
    if isinstance(o, set):
        return sorted(o)
    return str(o)


def _plain(data):
    """Round-trip through JSON so YAML gets plain types only."""
    return json.loads(json.dumps(data, default=_default))


def export(data: dict, rows: list[dict] | None, path: str | Path, fmt: str) -> Path:
    """Write ``data`` (JSON/YAML) or ``rows`` (CSV) to ``path``."""
    path = Path(path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        path.write_text(json.dumps(data, indent=2, default=_default) + "\n", encoding="utf-8")
    elif fmt == "yaml":
        import yaml

        path.write_text(
            yaml.safe_dump(_plain(data), sort_keys=False, allow_unicode=True), encoding="utf-8"
        )
    elif fmt == "csv":
        rows = _plain(rows or [])
        fields: list[str] = []
        for r in rows:
            fields.extend(k for k in r if k not in fields)
        with open(path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields or ["empty"])
            writer.writeheader()
            for r in rows:
                writer.writerow(
                    {k: "; ".join(v) if isinstance(v, list) else v for k, v in r.items()}
                )
    else:
        raise ValueError(f"unknown format {fmt!r}")
    return path
