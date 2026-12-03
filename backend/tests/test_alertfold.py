import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from alertfold import cli
from alertfold.api import SAMPLES, app
from alertfold.fold import FoldError, _dur, _pct, analyze, find_inhibitions, inhibit_yaml, parse

SAMPLE = SAMPLES["platform-14d"]
client = TestClient(app)
T0 = datetime(2026, 1, 5, tzinfo=UTC)


def alert(name, start, minutes, sev="warning", **labels):
    return {
        "labels": {"alertname": name, "severity": sev, **labels},
        "startsAt": (T0 + start).isoformat(),
        "endsAt": (T0 + start + timedelta(minutes=minutes)).isoformat(),
    }


def node_outages(n=6):
    out = []
    for i in range(n):
        s = timedelta(days=i, hours=3)
        node = f"n{i % 3}"
        out.append(alert("NodeDown", s, 30, "critical", node=node))
        out.append(alert("PodNotReady", s + timedelta(minutes=1), 28, node=node, pod=f"p{i}"))
        out.append(alert("Unrelated", s + timedelta(hours=5), 20, node=node))
    return out


def test_parse_formats_and_dedupe():
    a = alert("X", timedelta(0), 10, node="a")
    body = [
        {"receiver": "r", "alerts": [a]},
        {"receiver": "r", "alerts": [{**a, "endsAt": (T0 + timedelta(minutes=20)).isoformat()}]},
    ]
    ev = parse(json.dumps(body))
    assert len(ev) == 1 and ev[0].minutes == 20  # same series + start merged, latest end kept
    csv = "starts_at,ends_at,alertname,labels\n2026-01-05T00:00:00Z,2026-01-05T00:05:00Z,Y,node=a;severity=critical\n"
    ev = parse(csv)
    assert ev[0].labels == {"alertname": "Y", "node": "a", "severity": "critical"}
    open_alert = {"labels": {"alertname": "Z"}, "startsAt": "2026-01-05T00:00:00Z", "endsAt": "0001-01-01T00:00:00Z"}
    other = alert("W", timedelta(hours=2), 1)
    ev = parse(json.dumps([open_alert, other]))
    assert next(e for e in ev if e.name == "Z").minutes == 121  # still firing -> ends at the last timestamp seen


@pytest.mark.parametrize(
    ("text", "msg"),
    [
        ("", "empty"),
        ("{bad", "invalid JSON"),
        ("[1]", "list of alerts"),
        ('[{"alerts": [1]}]', "objects"),
        ('[{"labels": {}}]', "alertname"),
        ('[{"labels": {"alertname": "a"}}]', "startsAt"),
        ('[{"labels": {"alertname": "a"}, "startsAt": "nope"}]', "invalid timestamp"),
        (
            '[{"labels": {"alertname": "a"}, "startsAt": "2026-01-02T00:00:00Z", "endsAt": "2026-01-01T00:00:00Z"}]',
            "before",
        ),
        ("a,b\n1,2", "CSV needs"),
        ("[]", "no alerts"),
    ],
)
def test_parse_errors(text, msg):
    with pytest.raises(FoldError, match=msg):
        parse(text)


def test_inhibition_found_on_shared_label():
    rules = find_inhibitions(parse(json.dumps(node_outages())))
    assert len(rules) == 1
    r = rules[0]
    assert (r["source"], r["target"], r["equal"]) == ("NodeDown", "PodNotReady", ["node"])
    assert r["coverage"] == 1.0 and r["suppressed"] == 6 and r["median_lead_s"] == 60
    yml = inhibit_yaml(rules, {})
    assert 'alertname = "NodeDown"' in yml and "equal: [node]" in yml
    assert inhibit_yaml([], {}) == "inhibit_rules: []\n"


def test_always_firing_alert_is_not_a_cause():
    evs = node_outages() + [alert("CertExpiring", timedelta(0), 60 * 24 * 7, node="n0")]
    rules = find_inhibitions(parse(json.dumps(evs)))
    assert all(r["source"] != "CertExpiring" for r in rules)


def test_flapping_short_lived_and_stale():
    evs = [alert("Disk", timedelta(minutes=30 * i), 3, node="db") for i in range(20)]
    evs += [alert("Throttle", timedelta(hours=i * 7), 1 if i % 4 else 20, pod=f"p{i}") for i in range(20)]
    evs += [alert("Cert", timedelta(0), 60 * 24 * 5)]
    res = analyze(json.dumps(evs))
    assert res["flapping"][0]["alertname"] == "Disk" and res["flapping"][0]["firings"] == 20
    assert res["flapping"][0]["suggest_for"] == "3m"
    assert res["short_lived"][0]["alertname"] == "Throttle"
    assert res["stale"][0]["alertname"] == "Cert"
    assert res["pages_after"] < res["pages_before"]


def test_helpers():
    assert _pct([], 0.5) == 0 and _pct([1, 3], 0.5) == 2
    assert _dur(0.2) == "1m" and _dur(59) == "59m" and _dur(61) == "2h"


def test_sample_story():
    res = analyze(SAMPLE.read_text())
    pairs = {(r["source"], r["target"]) for r in res["inhibitions"]}
    assert ("NodeDown", "KubePodNotReady") in pairs and ("PostgresDown", "SLOBurnRateFast") in pairs
    assert all(r["source"] != "CertificateExpiringSoon" for r in res["inhibitions"])
    assert res["flapping"][0]["alertname"] == "DiskSpaceLow"
    assert res["short_lived"][0]["alertname"] == "CPUThrottlingHigh"
    assert 60 < res["reduction_pct"] < 90
    assert res["top_incidents"][0]["root"] == "NodeDown"


def test_api():
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/api/samples").json() == ["platform-14d"]
    r = client.post("/api/analyze", json={"sample": "platform-14d"})
    assert r.status_code == 200 and r.json()["source"] == "sample 'platform-14d'"
    assert r.headers["referrer-policy"] == "no-referrer"
    up = client.post("/api/analyze", json={"data": json.dumps(node_outages())})
    assert up.status_code == 200 and up.json()["source"] == "upload"
    assert client.post("/api/analyze", json={"data": "{bad"}).status_code == 422
    assert client.post("/api/analyze", json={"sample": None}).status_code == 422
    big = client.post(
        "/api/analyze", content=b"{}", headers={"content-length": "99999999", "content-type": "application/json"}
    )
    assert big.status_code == 413
    assert "AlertFold" in client.get("/").text


def test_cli(tmp_path, capsys):
    yml = tmp_path / "inhibit.yml"
    assert cli.main(["analyze", str(SAMPLE), "--yaml", str(yml)]) == 1
    assert "INHIBIT  NodeDown" in capsys.readouterr().out
    assert "source_matchers" in yml.read_text()
    assert cli.main(["analyze", str(SAMPLE), "--format", "json"]) == 1
    assert "swimlanes" not in json.loads(capsys.readouterr().out)
    quiet = tmp_path / "quiet.json"
    quiet.write_text(json.dumps([alert("A", timedelta(hours=i * 5), 30, node=f"x{i}") for i in range(4)]))
    assert cli.main(["analyze", str(quiet)]) == 0
    assert cli.main(["analyze", str(tmp_path / "missing.json")]) == 2
    Path(tmp_path / "bad.json").write_text("{")
    assert cli.main(["analyze", str(tmp_path / "bad.json")]) == 2
