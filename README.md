<div align="center">

# 🔔 AlertFold

**382 alerts in two weeks. How many should have woken someone up?**
AlertFold reads your alert history and finds the noise: alerts that only fire *because* another alert is already
firing (and writes the Alertmanager `inhibit_rules` for them), flapping alerts, alerts that resolve before anyone
could act, alerts that never resolve — and folds bursts into incidents.

`inhibition-rule mining` · `flapping detection` · `for / keep_firing_for suggestions` · `incident folding` · `pages before vs after` · `Alertmanager YAML` · `CLI + API + dashboard`

![Dashboard](docs/screenshots/dashboard.png)

</div>

## How it works

- **Inhibition rules** — for every pair of alert names A → B and every shared label with more than one value
  (`node`, `db`, `service`, …), count how many B firings started while A was already firing with the same label value
  (and at most 15 minutes after A started). High coverage + A starting first = A is the cause. Alerts that fire
  almost all the time are ignored as causes. Output: Alertmanager `inhibit_rules` with `source_matchers`,
  `target_matchers` and `equal`.
- **Flapping** — the same series firing ≥ 6 times a day with short firings and short gaps → `for:` (P90 of firing
  length) and `keep_firing_for:` (P75 of gaps).
- **Too short** — ≥ 60 % of firings resolve in under 5 minutes → a longer `for:`.
- **Stale** — firing for 3+ days: fix it or turn it into a ticket with an owner.
- **Incidents** — alerts that start within 5 minutes and share a node, service, database or a found rule are
  folded into one incident; the earliest, rule-source alert is reported as the likely root.
- **Pages before / after** — today every alert pages; after = inhibited and too-short firings dropped, flapping
  series paged at most every 4 h, incidents paged once.

## Example (synthetic 14-day history of a Kubernetes platform, `scripts/make_samples.py`)

| | Today | After AlertFold |
|---|---:|---:|
| Pages | 382 | 89 (−76.7 %) |
| Critical pages at night | 15 | 3 |

Rules found: `NodeDown` ⟶ `KubePodNotReady`, `TargetDown`, `HighLatencyP99` (equal `node`);
`PostgresDown` ⟶ `APIHighErrorRate`, `SLOBurnRateFast` (equal `db`). `DiskSpaceLow` on db-2 flapped 102 times;
`CPUThrottlingHigh` resolves in a median of 2 minutes; a certificate alert has fired for 13.7 days.
These numbers describe the synthetic sample, not a real system.

## Quick start

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn alertfold.api:app --port 8410                   # dashboard: http://localhost:8410
```

### CLI

```bash
python -m alertfold analyze alerts.json                       # Alertmanager webhook bodies or /api/v2/alerts output
python -m alertfold analyze alerts.csv --yaml inhibit.yml     # CSV: starts_at, ends_at, alertname, labels (k=v;k=v)
python -m alertfold analyze alerts.json --format json
```

Exit codes: `0` nothing to fold · `1` suggestions found · `2` invalid input.

### Getting alert history

- log the bodies your Alertmanager webhook receiver gets (one JSON array), or
- export `ALERTS` / `ALERTS_FOR_STATE` from Prometheus into the CSV format, or
- save `GET /api/v2/alerts` snapshots.

### API

`POST /api/analyze` with `{"sample": "platform-14d"}` or `{"data": "<json or csv text>"}` · `GET /health` · OpenAPI at `/docs`.

## Engineering

Standard-library analysis, FastAPI API, single-file dashboard with an SVG swimlane timeline, input limits and
validation, security headers and CSP, pytest with a ≥ 85 % coverage gate, ruff, pip-audit, Dependabot and GitHub Actions CI.

## Limits

Co-occurrence is evidence, not proof: review each suggested rule before rolling it out, and keep the inhibited
alert visible in dashboards. Time is treated as UTC.

## License

MIT
