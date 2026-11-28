"""Export CSV + JSON du résumé."""
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

FIELDS = ["src_ip", "period", "count", "max_severity", "hosts", "rules",
          "reputation", "score", "enriched"]


def export_report(summary: list[dict], out_dir: str = "reports") -> tuple[str, str]:
    Path(out_dir).mkdir(exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    json_path = Path(out_dir) / f"alert_summary_{ts}.json"
    json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    csv_path = Path(out_dir) / f"alert_summary_{ts}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        # extrasaction="ignore" : pas d'erreur si une clé n'est pas dans FIELDS
        writer = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        for row in summary:
            writer.writerow({
                **row,
                "hosts": ";".join(row.get("hosts", [])),
                "rules": ";".join(row.get("rules", [])),
            })
    return str(json_path), str(csv_path)
