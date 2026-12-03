"""AlertFold: turn an alert history into fewer, better pages.

Input is alert history — Alertmanager webhook bodies, /api/v2/alerts objects, or a CSV export. AlertFold finds:

- inhibition rules: alerts that almost always fire *because* another alert is already firing on the same node,
  instance, cluster… (e.g. NodeDown → KubePodNotReady), and writes the Alertmanager `inhibit_rules` YAML;
- flapping alerts: the same series firing and resolving again and again → `for:` and `keep_firing_for:`;
- short-lived alerts that resolve before anyone could act → a longer `for:`;
- stale alerts that have been firing for days;
- incidents: bursts of related alerts folded into one;
- an estimate of pages before and after applying the suggestions.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import statistics
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

MAX_EVENTS = 200_000
TOPO_LABELS = ("node", "instance", "pod", "service", "namespace", "cluster", "job", "db")
IGNORED_LABELS = {"alertname", "severity", "prometheus", "receiver", "team", "summary", "description", "runbook_url"}


class FoldError(ValueError):
    pass


@dataclass
class Event:
    name: str
    labels: dict[str, str]
    start: datetime
    end: datetime

    @property
    def fp(self) -> str:
        return hashlib.sha1(json.dumps(sorted(self.labels.items())).encode(), usedforsecurity=False).hexdigest()[:12]

    @property
    def minutes(self) -> float:
        return (self.end - self.start).total_seconds() / 60


def _ts(v: object, field: str) -> datetime:
    if not isinstance(v, str) or not v:
        raise FoldError(f"{field} is missing")
    try:
        t = datetime.fromisoformat(v.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise FoldError(f"{field}: invalid timestamp {v[:40]!r}") from exc
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _clean_labels(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict) or not raw.get("alertname"):
        raise FoldError("every alert needs labels with an alertname")
    return {str(k)[:64]: str(v)[:200] for k, v in list(raw.items())[:40]}


def parse(text: str) -> list[Event]:
    text = text.strip()
    if not text:
        raise FoldError("empty input")
    raw: list[tuple[dict, str, str | None]] = []
    if text[0] in "[{":
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise FoldError("invalid JSON") from exc
        items = data if isinstance(data, list) else [data]
        for it in items:
            if not isinstance(it, dict):
                raise FoldError("JSON must be a list of alerts or webhook bodies")
            for a in it.get("alerts", [it]) if "alerts" in it else [it]:
                if not isinstance(a, dict):
                    raise FoldError("alerts must be objects")
                raw.append((a.get("labels"), a.get("startsAt"), a.get("endsAt")))
    else:
        reader = csv.DictReader(io.StringIO(text))
        if not reader.fieldnames or not {"starts_at", "alertname"} <= set(reader.fieldnames):
            raise FoldError("CSV needs columns starts_at, ends_at, alertname, labels (k=v;k=v)")
        for row in reader:
            labels = {"alertname": row["alertname"]}
            for kv in (row.get("labels") or "").split(";"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    labels[k.strip()] = v.strip()
            raw.append((labels, row.get("starts_at"), row.get("ends_at")))
    if len(raw) > MAX_EVENTS:
        raise FoldError(f"at most {MAX_EVENTS:,} alerts")
    # webhook payloads repeat the same alert many times: keep one event per (series, start), latest end
    merged: dict[tuple[str, datetime], Event] = {}
    for labels, s, e in raw:
        lab = _clean_labels(labels)
        start = _ts(s, "startsAt")
        end = _ts(e, "endsAt") if e and not str(e).startswith("0001") else None
        ev = Event(lab["alertname"], lab, start, end or start)
        key = (ev.fp, start)
        if key in merged:
            if end and end > merged[key].end:
                merged[key].end = end
        else:
            merged[key] = ev
        if end is None:
            merged[key].end = max(merged[key].end, start)
            merged[key].labels.setdefault("__open", "1")
    events = sorted(merged.values(), key=lambda x: x.start)
    if not events:
        raise FoldError("no alerts found")
    horizon = max(max(e.end for e in events), max(e.start for e in events))
    for e in events:  # still-firing alerts end "now" (= last timestamp seen)
        if e.labels.pop("__open", None):
            e.end = horizon
        if e.end < e.start:
            raise FoldError(f"{e.name}: endsAt before startsAt")
    return events


def _pct(xs: list[float], q: float) -> float:
    xs = sorted(xs)
    if not xs:
        return 0.0
    i = (len(xs) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return xs[lo] + (xs[hi] - xs[lo]) * (i - lo)


def _dur(minutes: float) -> str:
    m = max(1, math.ceil(minutes))
    return f"{m}m" if m < 60 else f"{math.ceil(m / 60)}h"


def find_inhibitions(events: list[Event], min_support: int = 5, min_coverage: float = 0.6) -> list[dict]:
    by_name: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_name[e.name].append(e)
    out = []
    names = list(by_name)
    span = max((max(e.end for e in events) - events[0].start).total_seconds(), 1.0)
    # labels with a single value everywhere (e.g. one cluster) say nothing about cause
    values: dict[str, set[str]] = defaultdict(set)
    for e in events:
        for k, v in e.labels.items():
            values[k].add(v)
    for tgt in names:
        targets = by_name[tgt]
        if len(targets) < min_support:
            continue
        best = None
        for src in names:
            if src == tgt:
                continue
            sources = by_name[src]
            if len(sources) > len(targets) * 2 and len(sources) > 20:
                continue  # a very common alert would "explain" everything
            if sum((x.end - x.start).total_seconds() for x in sources) / span > 0.3:
                continue  # an alert that is (almost) always firing is not a cause, it is background
            keys = (
                set().union(*(s.labels for s in sources)) & set().union(*(t.labels for t in targets))
            ) - IGNORED_LABELS
            keys = {k for k in keys if len(values[k]) > 1}
            for key in keys:
                index: dict[str, list[Event]] = defaultdict(list)
                for s in sources:
                    if key in s.labels:
                        index[s.labels[key]].append(s)
                covered, lead = 0, []
                for t in targets:
                    for s in index.get(t.labels.get(key, "\0"), ()):
                        if (
                            s.start <= t.start + timedelta(seconds=30)
                            and s.end >= t.start
                            and t.start - s.start <= timedelta(minutes=15)
                        ):
                            covered += 1
                            lead.append((t.start - s.start).total_seconds())
                            break
                cov = covered / len(targets)
                if covered >= min_support and cov >= min_coverage:
                    # how much of the source's firing time does the target share? (a cause, not a coincidence)
                    src_hits = sum(
                        1
                        for s in sources
                        if any(
                            t.labels.get(key) == s.labels.get(key)
                            and s.start - timedelta(seconds=30) <= t.start <= s.end
                            for t in targets
                        )
                    )
                    cand = {
                        "source": src,
                        "target": tgt,
                        "equal": [key],
                        "coverage": round(cov, 3),
                        "suppressed": covered,
                        "source_hits": src_hits,
                        "source_count": len(sources),
                        "median_lead_s": round(statistics.median(lead), 0),
                    }
                    # prefer full coverage, then more suppressed alerts, then the source that starts earliest (the cause)
                    score = (
                        round(cov, 1),
                        covered,
                        cand["median_lead_s"],
                        -TOPO_LABELS.index(key) if key in TOPO_LABELS else -99,
                    )
                    if best is None or score > best[0]:
                        best = (score, cand)
        if best:
            out.append(best[1])
    # drop mutual pairs: keep the direction where the source starts first
    keep = []
    for c in out:
        rev = next((d for d in out if d["source"] == c["target"] and d["target"] == c["source"]), None)
        if rev and (
            rev["median_lead_s"] > c["median_lead_s"]
            or (rev["median_lead_s"] == c["median_lead_s"] and rev["suppressed"] > c["suppressed"])
        ):
            continue
        keep.append(c)
    keep.sort(key=lambda c: -c["suppressed"])
    return keep


def inhibit_yaml(rules: list[dict], severities: dict[str, str]) -> str:
    if not rules:
        return "inhibit_rules: []\n"
    lines = ["inhibit_rules:"]
    for r in rules:
        lines += [
            f"  # {r['target']} fired while {r['source']} was firing on the same {r['equal'][0]} in {r['coverage'] * 100:.0f}% of cases",
            "  - source_matchers:",
            f'      - alertname = "{r["source"]}"',
            "    target_matchers:",
            f'      - alertname = "{r["target"]}"',
            f"    equal: [{', '.join(r['equal'])}]",
        ]
    return "\n".join(lines) + "\n"


def find_flapping(events: list[Event]) -> list[dict]:
    series: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        series[e.fp].append(e)
    out = []
    for evs in series.values():
        if len(evs) < 6:
            continue
        evs.sort(key=lambda e: e.start)
        gaps = [(b.start - a.end).total_seconds() / 60 for a, b in zip(evs, evs[1:], strict=False)]
        durs = [e.minutes for e in evs]
        # flapping = many short firings close together
        best_day = max(sum(1 for x in evs if e.start <= x.start < e.start + timedelta(hours=24)) for e in evs)
        if best_day >= 6 and statistics.median(durs) < 15 and statistics.median(gaps) < 60:
            e0 = evs[0]
            out.append(
                {
                    "alertname": e0.name,
                    "labels": {k: v for k, v in e0.labels.items() if k not in IGNORED_LABELS},
                    "firings": len(evs),
                    "max_per_day": best_day,
                    "median_minutes": round(statistics.median(durs), 1),
                    "median_gap_minutes": round(statistics.median(gaps), 1),
                    "suggest_for": _dur(_pct(durs, 0.9)),
                    "suggest_keep_firing_for": _dur(_pct(gaps, 0.75)),
                    "timeline": [[e.start.isoformat(), e.end.isoformat()] for e in evs[:300]],
                }
            )
    out.sort(key=lambda f: -f["firings"])
    return out


def find_short_lived(events: list[Event], flapping_names: set[str]) -> list[dict]:
    by_name: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_name[e.name].append(e)
    out = []
    for name, evs in by_name.items():
        if name in flapping_names or len(evs) < 10:
            continue
        short = [e for e in evs if e.minutes < 5]
        if len(short) / len(evs) >= 0.6:
            out.append(
                {
                    "alertname": name,
                    "count": len(evs),
                    "short_pct": round(100 * len(short) / len(evs), 1),
                    "median_minutes": round(statistics.median(e.minutes for e in evs), 1),
                    "suggest_for": _dur(max(5, _pct([e.minutes for e in short], 0.9) * 1.5)),
                }
            )
    out.sort(key=lambda x: -x["count"])
    return out


def find_incidents(events: list[Event], rules: list[dict], window_min: float = 5) -> list[list[int]]:
    parent = list(range(len(events)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    linked = {(r["source"], r["target"]): r["equal"][0] for r in rules}
    j0 = 0
    for i, e in enumerate(events):
        while events[j0].start < e.start - timedelta(minutes=window_min):
            j0 += 1
        for j in range(j0, i):
            o = events[j]
            share = any(k in e.labels and e.labels.get(k) == o.labels.get(k) for k in ("node", "service", "db"))
            via_rule = any(
                key in e.labels and e.labels.get(key) == o.labels.get(key)
                for pair, key in linked.items()
                if pair in ((o.name, e.name), (e.name, o.name))
            )
            if share or via_rule:
                union(i, j)
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(events)):
        groups[find(i)].append(i)
    return sorted(groups.values(), key=lambda g: events[g[0]].start)


def analyze(text: str) -> dict:
    events = parse(text)
    first, last = events[0].start, max(e.end for e in events)
    days = max(1.0, (last - first).total_seconds() / 86400)
    severities = {e.name: e.labels.get("severity", "") for e in events}
    rules = find_inhibitions(events)
    flapping = find_flapping(events)
    short = find_short_lived(events, {f["alertname"] for f in flapping})
    stale = []
    by_name: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_name[e.name].append(e)
    for name, evs in by_name.items():
        long = [e for e in evs if e.minutes >= 3 * 24 * 60]
        if long:
            stale.append(
                {"alertname": name, "series": len(long), "longest_days": round(max(e.minutes for e in long) / 1440, 1)}
            )

    # pages before / after
    inhibited = set()
    rule_keys = {(r["source"], r["target"]): r["equal"][0] for r in rules}
    by_src: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_src[e.name].append(e)
    for idx, t in enumerate(events):
        for (src, tgt), key in rule_keys.items():
            if t.name != tgt:
                continue
            if any(
                s.labels.get(key) == t.labels.get(key)
                and s.start <= t.start + timedelta(seconds=30)
                and s.end >= t.start
                and t.start - s.start <= timedelta(minutes=15)
                for s in by_src[src]
            ):
                inhibited.add(idx)
                break
    flap_fps = {Event(f["alertname"], {**f["labels"]}, first, first).fp for f in flapping}
    short_for = {
        s["alertname"]: int(s["suggest_for"][:-1]) * (60 if s["suggest_for"].endswith("h") else 1) for s in short
    }
    flap_for = {
        f["alertname"]: int(f["suggest_for"][:-1]) * (60 if f["suggest_for"].endswith("h") else 1) for f in flapping
    }
    kept: list[int] = []
    flap_last: dict[str, datetime] = {}
    for idx, e in enumerate(events):
        if idx in inhibited:
            continue
        need = short_for.get(e.name) or 0
        if need and e.minutes < need:
            continue
        flap_key = next(
            (
                fp
                for fp in flap_fps
                if fp == Event(e.name, {k: v for k, v in e.labels.items() if k not in IGNORED_LABELS}, first, first).fp
            ),
            None,
        )
        if flap_key:
            if e.minutes < flap_for.get(e.name, 0):
                continue
            if flap_key in flap_last and e.start - flap_last[flap_key] < timedelta(hours=4):
                continue
            flap_last[flap_key] = e.start
        kept.append(idx)
    kept_events = [events[i] for i in kept]
    incidents_after = find_incidents(kept_events, rules) if kept_events else []
    incidents_all = find_incidents(events, rules)

    def night(e: Event) -> bool:
        return e.labels.get("severity") == "critical" and (e.start.hour >= 22 or e.start.hour < 7)

    # per-day series for charts
    nd = math.ceil(days) + 1
    per_day_before = [0] * nd
    per_day_after = [0] * nd
    for e in events:
        per_day_before[min(nd - 1, (e.start - first).days)] += 1
    for g in incidents_after:
        per_day_after[min(nd - 1, (kept_events[g[0]].start - first).days)] += 1
    top = Counter(e.name for e in events).most_common(12)
    inc_out = []
    for g in sorted(incidents_all, key=len, reverse=True)[:12]:
        evs = [events[i] for i in g]
        names = Counter(e.name for e in evs)
        root = min(evs, key=lambda e: (e.start, -sum(1 for r in rules if r["source"] == e.name)))
        inc_out.append(
            {
                "start": evs[0].start.isoformat(),
                "minutes": round((max(e.end for e in evs) - evs[0].start).total_seconds() / 60, 1),
                "alerts": len(evs),
                "root": root.name,
                "root_labels": {k: v for k, v in root.labels.items() if k in TOPO_LABELS},
                "names": names.most_common(6),
            }
        )
    swim = []
    for name, _ in top[:8]:
        swim.append(
            {
                "alertname": name,
                "severity": severities.get(name, ""),
                "spans": [[(e.start - first).total_seconds() / 3600, max(0.05, e.minutes / 60)] for e in by_name[name]][
                    :2000
                ],
            }
        )
    return {
        "from": first.isoformat(),
        "to": last.isoformat(),
        "days": round(days, 1),
        "alerts": len(events),
        "series": len({e.fp for e in events}),
        "pages_before": len(events),
        "pages_after": len(incidents_after),
        "reduction_pct": round(100 * (1 - len(incidents_after) / len(events)), 1),
        "night_pages_before": sum(1 for e in events if night(e)),
        "night_pages_after": sum(1 for g in incidents_after if night(kept_events[g[0]])),
        "incidents": len(incidents_all),
        "inhibitions": rules,
        "inhibit_yaml": inhibit_yaml(rules, severities),
        "flapping": flapping,
        "short_lived": short,
        "stale": stale,
        "top_alerts": [{"alertname": n, "count": c, "severity": severities.get(n, "")} for n, c in top],
        "top_incidents": inc_out,
        "per_day": {"before": per_day_before, "after": per_day_after, "start": first.date().isoformat()},
        "swimlanes": swim,
        "hours": round((last - first).total_seconds() / 3600, 2),
    }
