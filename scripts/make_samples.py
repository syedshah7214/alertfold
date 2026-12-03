"""Synthetic 14-day alert history of a Kubernetes platform, as Alertmanager webhook bodies (seeded).

Scenarios: node failures that drag pod/target/latency alerts with them, a Postgres outage that causes API error
alerts, a disk alert flapping around its threshold, CPU throttling spikes that resolve in a minute or two,
a certificate alert that never resolves, and background noise.
"""

import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "backend" / "alertfold" / "samples" / "platform-14d.json"
r = random.Random(11)
T0 = datetime(2026, 11, 16, tzinfo=UTC)
alerts = []


def add(name, labels, start, minutes, severity="warning"):
    end = start + timedelta(minutes=minutes)
    lab = {"alertname": name, "severity": severity, "cluster": "prod-eu-1", **labels}
    alerts.append({"status": "resolved", "labels": lab, "startsAt": start.isoformat().replace("+00:00", "Z"), "endsAt": end.isoformat().replace("+00:00", "Z")})


nodes = [f"node-{i}" for i in range(1, 13)]
services = ["checkout", "orders", "catalog", "payments", "search", "cart"]

# 1) node failures: NodeDown -> pods on that node, exporters, latency of their services
for day, node in ((2, "node-7"), (6, "node-3"), (9, "node-7"), (12, "node-11")):
    s = T0 + timedelta(days=day, hours=r.randint(0, 23), minutes=r.randint(0, 59))
    dur = r.randint(18, 50)
    add("NodeDown", {"node": node, "instance": f"{node}:9100", "job": "node-exporter"}, s, dur, "critical")
    for k in range(r.randint(9, 14)):
        svc = r.choice(services)
        add("KubePodNotReady", {"node": node, "namespace": "shop", "pod": f"{svc}-{r.randint(1000, 9999)}", "service": svc}, s + timedelta(seconds=r.randint(30, 120)), dur - 1)
    for job in ("node-exporter", "cadvisor", "kubelet"):
        add("TargetDown", {"node": node, "job": job, "instance": f"{node}:{r.randint(9000, 10300)}"}, s + timedelta(seconds=r.randint(20, 90)), dur, "warning")
    for svc in r.sample(services, 3):
        add("HighLatencyP99", {"service": svc, "node": node, "namespace": "shop"}, s + timedelta(minutes=r.randint(1, 3)), dur - 2, "critical")

# 2) Postgres outage -> API error rates of services that use it (same db label)
for day in (4, 10):
    s = T0 + timedelta(days=day, hours=r.choice([2, 3, 14]), minutes=r.randint(0, 59))
    dur = r.randint(12, 25)
    add("PostgresDown", {"db": "orders-pg", "instance": "orders-pg-0:5432"}, s, dur, "critical")
    for svc in ("checkout", "orders", "payments"):
        add("APIHighErrorRate", {"service": svc, "db": "orders-pg", "namespace": "shop"}, s + timedelta(seconds=r.randint(40, 150)), dur, "critical")
        add("SLOBurnRateFast", {"service": svc, "db": "orders-pg", "namespace": "shop"}, s + timedelta(minutes=r.randint(2, 5)), dur, "critical")
# some independent API error alerts too
for _ in range(3):
    s = T0 + timedelta(days=r.uniform(0, 14))
    add("APIHighErrorRate", {"service": r.choice(services), "db": "catalog-pg", "namespace": "shop"}, s, r.randint(5, 15), "critical")

# 3) disk alert flapping around the 85 % threshold on db-2
t = T0 + timedelta(days=3)
while t < T0 + timedelta(days=11):
    if r.random() < 0.55:
        add("DiskSpaceLow", {"node": "db-2", "instance": "db-2:9100", "mountpoint": "/var/lib/postgresql"}, t, r.uniform(1.5, 6))
    t += timedelta(minutes=r.randint(12, 45))
    if 21 <= t.hour or t.hour < 6:  # nightly vacuum frees space
        t += timedelta(hours=8)

# 4) CPU throttling spikes that resolve within minutes
for _ in range(140):
    s = T0 + timedelta(days=r.uniform(0, 14))
    add("CPUThrottlingHigh", {"namespace": "shop", "pod": f"{r.choice(services)}-{r.randint(1000, 9999)}", "container": "app"}, s, r.choice([1, 1, 2, 2, 3, 4, 7, 12]))

# 5) an alert nobody fixes
add("CertificateExpiringSoon", {"namespace": "ingress", "secret": "wildcard-shop-tls"}, T0 + timedelta(hours=5), 14 * 24 * 60 - 400)

# 6) background noise
for _ in range(45):
    s = T0 + timedelta(days=r.uniform(0, 14))
    name, sev = r.choice([("KubeJobFailed", "warning"), ("HighMemoryUsage", "warning"), ("ContainerRestarting", "warning"), ("ErrorBudgetLow", "info")])
    add(name, {"namespace": r.choice(["shop", "batch", "monitoring"]), "pod": f"x-{r.randint(100, 999)}"}, s, r.randint(3, 90), sev)

alerts.sort(key=lambda a: a["startsAt"])
# Alertmanager webhook bodies: grouped batches of alerts, as a receiver would log them
bodies = [{"receiver": "pagerduty", "status": "resolved", "alerts": alerts[i : i + 7]} for i in range(0, len(alerts), 7)]
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(bodies, separators=(",", ":")))
print(OUT.name, len(alerts), "alerts", OUT.stat().st_size // 1024, "KB")
