"""Scheduled webhook proof using a disposable, loopback-only OpenObserve."""

import argparse
import base64
import datetime
import json
import os
import secrets
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PACK = Path(__file__).resolve().parent
SERIES = [
    ("o2router.limits.refused", {"kind": "tokens"}, "sum"),
    ("o2router.usage.spool.waiting", {"sink": "ledger"}, "gauge"),
    ("o2router.usage.queue.refused", {"sink": "ledger"}, "sum"),
    ("o2router.pii.requests", {"action": "error"}, "sum"),
    ("o2router.routing.breaker.trips", {}, "sum"),
    ("o2router.mcpguard.connections", {"outcome": "blocked"}, "sum"),
    ("o2router.apikeys.cache.stale", {}, "gauge"),
    ("o2router.edge.requests", {"listener": "public", "status_class": "5xx"}, "sum"),
    ("o2router.edge.requests", {"listener": "public", "status_class": "2xx"}, "sum"),
]


def command(*args, env=None):
    return subprocess.check_output(args, text=True, env=env).strip()


def attrib(kv):
    return [{"key": k, "value": {"stringValue": v}} for k, v in kv.items()]


def prove(url, auth, queries_only):
    def api(path, body=None):
        req = urllib.request.Request(
            url + path, data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": auth, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as res:
                data = res.read()
                return json.loads(data) if data else None
        except urllib.error.HTTPError as err:
            raise RuntimeError(f"{path}: HTTP {err.code}: {err.read()[:500]!r}") from err

    start = time.monotonic()
    while True:
        try:
            api("/healthz")
            break
        except (OSError, RuntimeError):
            if time.monotonic() - start > 60:
                raise
            time.sleep(1)

    begin = int(time.time()) - 80 * 60

    def push(samples):
        metrics = []
        for name, labels, kind in SERIES:
            points = [{
                "startTimeUnixNano": str(begin * 10**9),
                "timeUnixNano": str(ts * 10**9),
                "attributes": attrib(labels),
                "asDouble": (ts - begin if labels.get("status_class") == "2xx"
                             else level if kind == "gauge" else count),
            } for ts, count, level in samples]
            metric = {"dataPoints": points}
            if kind == "sum":
                metric.update(aggregationTemporality=2, isMonotonic=True)
            metrics.append({"name": name, kind: metric})
        response = api("/api/default/v1/metrics", {"resourceMetrics": [{
            "resource": {"attributes": attrib({"service.name": "o2router", "service.instance.id": "fixture"})},
            "scopeMetrics": [{"scope": {"name": "o2router"}, "metrics": metrics}],
        }]})
        if response and (response.get("partialSuccess") or response.get("partial_success")):
            raise RuntimeError(f"OTLP ingest incomplete: {response}")

    # Evaluate fixed instants on OpenObserve itself, without waiting out a
    # 30-minute recovery window. The present is healthy when rules are loaded.
    history = [(begin + n, max(0, min(n - 300, 1200)), int(300 < n <= 1500))
               for n in range(0, 4801, 30)]
    push(history)

    def evaluate(expr, offset):
        instant = datetime.datetime.fromtimestamp(begin + offset, datetime.timezone.utc).isoformat()
        query = urllib.parse.urlencode({"query": expr, "time": instant})
        result = api("/api/default/prometheus/api/v1/query?" + query)
        if result["status"] != "success":
            raise RuntimeError(result)
        return result["data"]["result"]

    ready = time.monotonic() + 30
    while not evaluate("o2router_limits_refused", 1200):
        if time.monotonic() > ready:
            raise RuntimeError("Historical OTLP samples did not become queryable")
        time.sleep(1)
    api("/api/default/proof/_json", [{"alert_name": "baseline"}])
    api("/api/default/alerts/templates", {
        "name": "proof", "type": "http", "title": "",
        "body": '[{"alert_name":"{alert_name}","value":"{value}"}]',
    })
    api("/api/default/alerts/destinations", {
        "name": "o2router-alerts", "type": "http", "method": "post",
        "template": "proof", "url": "http://alert-proof:5080/api/default/proof/_json",
        "headers": {"Authorization": auth}, "skip_tls_verify": False,
    })
    api("/api/default/dashboards", json.loads((PACK / "dashboard.json").read_text()))
    rules = [json.loads(line) for line in command(
        "jq", "-c", "-f", PACK / "openobserve.jq", PACK / "rules.json",
    ).splitlines()]
    for r in rules:
        for offset, state in [(-60, "absent"), (240, "quiet"), (1200, "fault"), (4740, "recovered")]:
            result = evaluate(r["query_condition"]["promql"], offset)
            if bool(result) != (state == "fault"):
                raise RuntimeError(f"{r['name']} at {state}: {result}")
        api("/api/v2/default/alerts", r)

    pending = {r["name"] for r in rules}
    print(f"Dashboard imported; {len(pending)} rules verified absent, quiet, fault, recovered", flush=True)
    if queries_only:
        return
    fault = time.monotonic()
    timeout = max(r["pending_period_sec"] for r in rules) + 180
    while time.monotonic() - fault < timeout:
        ts = int(time.time())
        push([(ts, (ts - begin) * 10, 1)])
        hits = api("/api/default/_search", {"query": {
            "sql": 'select alert_name from "proof"', "start_time": begin * 10**6,
            "end_time": (ts + 1) * 10**6, "size": 200,
        }})["hits"]
        delivered = pending & {row["alert_name"] for row in hits}
        if delivered:
            print("Webhook received:", ", ".join(sorted(delivered)), flush=True)
            pending -= delivered
        if not pending:
            return
        time.sleep(15)
    raise RuntimeError("No scheduled delivery for " + ", ".join(sorted(pending)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queries-only", action="store_true", help="skip the scheduled webhook wait")
    args = parser.parse_args()
    image = command("docker", "compose", "-f", PACK.parent / "compose.yaml",
                    "--profile", "observability", "config", "--images")
    email = "test@o2router.local"
    password = secrets.token_urlsafe(24) + "-1aA"
    auth = "Basic " + base64.b64encode(f"{email}:{password}".encode()).decode()
    cid = command("docker", "run", "--pull=never", "-d", "--hostname", "alert-proof",
                  "--memory=768m", "--cpus=1", "-p", "127.0.0.1::5080",
                  "-e", "ZO_ROOT_USER_EMAIL", "-e", "ZO_ROOT_USER_PASSWORD",
                  # Historical PromQL queries need to include the ingester WAL.
                  "-e", "ZO_MAX_FILE_RETENTION_TIME=7200",
                  "-e", "ZO_TELEMETRY=false", "-e", "ZO_MMDB_DISABLE_DOWNLOAD=true",
                  "-e", "ZO_MODEL_PRICING_ENABLED=false", "-e", "ZO_SSRF_ALLOWED_HOSTS=alert-proof",
                  image, env=dict(os.environ, ZO_ROOT_USER_EMAIL=email, ZO_ROOT_USER_PASSWORD=password))
    try:
        prove("http://" + command("docker", "port", cid, "5080/tcp"), auth, args.queries_only)
    finally:
        command("docker", "rm", "-fv", cid)
