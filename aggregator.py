"""Agrégation par IP source + fenêtre temporelle."""
import re
from collections import defaultdict
from datetime import datetime, timezone


def _parse_ts(value: str) -> datetime:
    """Gère 'Z' et les offsets '+0000' (Wazuh) comme '+00:00'."""
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    m = re.search(r"([+-]\d{2})(\d{2})$", s)
    if m:
        s = s[: m.start()] + f"{m.group(1)}:{m.group(2)}"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def group_by_ip_and_period(events: list[dict], window_minutes: int = 60) -> list[dict]:
    groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for ev in events:
        if not ev.get("src_ip") or not ev.get("timestamp"):
            continue
        ts = _parse_ts(ev["timestamp"])
        epoch_min = int(ts.timestamp() // 60)
        bucket_min = (epoch_min // window_minutes) * window_minutes
        bucket = datetime.fromtimestamp(bucket_min * 60, tz=timezone.utc)
        groups[(ev["src_ip"], bucket.isoformat())].append(ev)

    summary = []
    for (ip, period), items in groups.items():
        summary.append({
            "src_ip": ip,
            "period": period,
            "count": len(items),
            "max_severity": max((i.get("severity") or 0) for i in items),
            "hosts": sorted({i["host"] for i in items if i.get("host")}),
            "rules": sorted({str(i["rule_id"]) for i in items if i.get("rule_id")}),
        })
    return sorted(summary, key=lambda x: -x["count"])
