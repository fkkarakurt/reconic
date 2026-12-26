"""Serialise a scanned :class:`Target` into machine- or human-readable output.

The non-console formats write to stdout (or a file) so Reconic can sit in a
pipeline and feed other tools. Progress and status always go to stderr, so even
``console`` mode leaves stdout clean when ``--silent`` is set.
"""

from __future__ import annotations

import csv
import io
import json
import sys

from rich.table import Table

from reconic.console import console
from reconic.core import scoring
from reconic.core.model import Target


def write(target: Target, fmt: str, path: str | None = None, silent: bool = False) -> None:
    if fmt == "console":
        _console(target, silent)
        return

    if fmt == "html":
        from reconic.output import report

        out = report.render(target, path)
        console.print(f"[good]report written:[/good] {out}")
        return

    if fmt == "json":
        doc = target.to_dict()
        doc["risk"] = scoring.score(target)
        payload = json.dumps(doc, indent=2, ensure_ascii=False)
    elif fmt == "jsonl":
        payload = "\n".join(
            json.dumps(f.to_dict(), ensure_ascii=False) for f in target.findings
        )
    elif fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["module", "kind", "value", "severity", "data"])
        for f in target.findings:
            writer.writerow(
                [f.module, f.kind, f.value, f.severity, json.dumps(f.data, ensure_ascii=False)]
            )
        payload = buf.getvalue().rstrip("\n")
    else:
        raise ValueError(f"unknown output format: {fmt}")

    if path:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
    else:
        sys.stdout.write(payload + "\n")


def _console(target: Target, silent: bool) -> None:
    if silent:
        # Clean stdout: one value per line, grep/pipe friendly.
        for f in target.findings:
            sys.stdout.write(f.value + "\n")
        return

    risk = scoring.score(target)
    counts = risk["severity_counts"]
    summary = "  ".join(
        f"{sev}:{counts[sev]}" for sev in ("critical", "high", "medium", "low")
        if counts.get(sev)
    )
    console.print(
        f"\n[accent]{target.domain}[/accent]  "
        f"risk [good]{risk['score']}/100[/good] (grade {risk['grade']})  {summary}"
    )
    if target.meta.get("waf"):
        console.print(f"[warn]WAF/CDN:[/warn] {target.meta['waf']}")
    console.print()

    # Lead with synthesised attack paths — the "what to act on" list.
    attack_paths = target.of_kind("attack_path")
    if attack_paths:
        console.print("[bad]ATTACK PATHS[/bad]")
        for p in attack_paths:
            console.print(f"  [bad]\u25b6[/bad] [{p.severity}] {p.value}")
            console.print(f"      [muted]{p.data.get('why', '')}[/muted]")
        console.print()

    kinds = sorted({f.kind for f in target.findings if f.kind != "attack_path"})
    if not kinds:
        console.print("[muted]No findings.[/muted]")
        return

    for kind in kinds:
        rows = target.of_kind(kind)
        table = Table(
            title=f"[accent]{kind}[/accent] ({len(rows)})",
            show_header=True,
            header_style="good",
            title_justify="left",
        )
        table.add_column("value", style="info", overflow="fold")
        table.add_column("severity", style="muted")
        table.add_column("detail", style="muted", overflow="fold")
        for f in rows:
            detail = ", ".join(f"{k}={v}" for k, v in f.data.items()) if f.data else ""
            table.add_row(f.value, f.severity, detail)
        console.print(table)
