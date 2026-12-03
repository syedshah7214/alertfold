"""AlertFold command line.

    python -m alertfold analyze alerts.json                    # Alertmanager webhook bodies or /api/v2/alerts
    python -m alertfold analyze alerts.csv --yaml inhibit.yml  # write the suggested inhibit_rules
    python -m alertfold analyze alerts.json --format json

Exit codes: 0 = nothing to fold, 1 = suggestions found (noise to remove), 2 = invalid input.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .fold import FoldError, analyze


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="alertfold", description="Fold alert noise into fewer, better pages")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze")
    a.add_argument("path")
    a.add_argument("--format", choices=["text", "json"], default="text")
    a.add_argument("--yaml", help="write suggested Alertmanager inhibit_rules to this file")
    args = p.parse_args(argv)
    try:
        res = analyze(Path(args.path).read_text(encoding="utf-8"))
    except (OSError, FoldError) as exc:
        print(f"alertfold: {exc}", file=sys.stderr)
        return 2
    if args.yaml:
        Path(args.yaml).write_text(res["inhibit_yaml"], encoding="utf-8")
    if args.format == "json":
        for f in res["flapping"]:
            f.pop("timeline")
        res.pop("swimlanes")
        print(json.dumps(res, indent=2))
    else:
        print(f"AlertFold: {res['alerts']} alerts over {res['days']} days → {res['incidents']} incidents")
        print(
            f"  pages {res['pages_before']} → {res['pages_after']} ({res['reduction_pct']}% fewer) · night pages {res['night_pages_before']} → {res['night_pages_after']}"
        )
        for r in res["inhibitions"]:
            print(
                f"  INHIBIT  {r['source']} ⊃ {r['target']} (equal {r['equal'][0]}, {r['coverage'] * 100:.0f}% of {r['target']}, -{r['suppressed']} pages)"
            )
        for f in res["flapping"]:
            print(
                f"  FLAPPING {f['alertname']} {f['labels'].get('instance', '')} fired {f['firings']}× (max {f['max_per_day']}/day) → for: {f['suggest_for']}, keep_firing_for: {f['suggest_keep_firing_for']}"
            )
        for s in res["short_lived"]:
            print(f"  SHORT    {s['alertname']}: {s['short_pct']}% resolve in < 5 min → for: {s['suggest_for']}")
        for s in res["stale"]:
            print(
                f"  STALE    {s['alertname']} firing for {s['longest_days']} days — fix it or silence it with an owner"
            )
    found = res["inhibitions"] or res["flapping"] or res["short_lived"] or res["stale"]
    return 1 if found else 0
