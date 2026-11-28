"""Chargement + extraction des champs clés des alertes Wazuh."""
import json
from pathlib import Path


def load_alerts(filepath: str) -> list[dict]:
    """Charge un fichier JSON (array) ou NDJSON (1 alerte / ligne)."""
    content = Path(filepath).read_text(encoding="utf-8")
    try:
        data = json.loads(content)
        return data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        alerts = []
        for line in content.splitlines():
            line = line.strip()
            if line:
                alerts.append(json.loads(line))
        return alerts


def extract_fields(alert: dict) -> dict:
    """Extrait les champs utiles d'une alerte (valeurs manquantes -> None)."""
    rule = alert.get("rule", {}) or {}
    agent = alert.get("agent", {}) or {}
    data = alert.get("data", {}) or {}
    return {
        "timestamp":   alert.get("timestamp"),
        "rule_id":     rule.get("id"),
        "severity":    rule.get("level"),
        "description": rule.get("description"),
        "host":        agent.get("name"),
        "agent_ip":    agent.get("ip"),
        "src_ip":      data.get("srcip") or data.get("src_ip"),
        "src_user":    data.get("srcuser") or data.get("src_user"),
    }
