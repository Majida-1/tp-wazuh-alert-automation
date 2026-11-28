#!/usr/bin/env python3
"""Active Response d'audit (semi-automatique) : journalise, ne bloque rien.

Installation : /var/ossec/active-response/bin/audit_ar.py
(chmod 750, propriétaire root:wazuh) puis déclaration dans ossec.conf,
à l'intérieur de l'élément <ossec_config> (voir README).
"""
import ipaddress
import json
import sys
from datetime import datetime, timezone

AUDIT_LOG = "/var/ossec/logs/ar_audit.log"
PROTECTED = ["127.0.0.0/8", "192.168.200.0/24"]  # jamais proposer de blocage
LEVEL_PROPOSE = 10


def audit(line: str) -> None:
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(AUDIT_LOG, "a", encoding="utf-8") as f:
        f.write(f"{ts} {line}\n")


def main() -> None:
    try:
        msg = json.loads(sys.stdin.readline())
    except json.JSONDecodeError:
        audit("ERROR entree JSON invalide")
        return
    if msg.get("command") != "add":
        return
    alert = msg.get("parameters", {}).get("alert", {})
    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    srcip = (alert.get("data") or {}).get("srcip")
    ctx = f"rule={rule.get('id')} level={rule.get('level')} agent={agent.get('name')} srcip={srcip}"

    try:
        addr = ipaddress.ip_address(srcip)
    except (ValueError, TypeError):
        audit(f"NO_VALID_SRCIP {ctx}")
        return
    if any(addr in ipaddress.ip_network(n) for n in PROTECTED):
        audit(f"SKIP_PROTECTED {ctx}")
    elif int(rule.get("level", 0)) >= LEVEL_PROPOSE:
        audit(f"BLOCK_PROPOSED {ctx} | validation analyste requise "
              f"(commande NON executee : iptables -I INPUT -s {srcip} -j DROP)")
    else:
        audit(f"OBSERVE {ctx}")


if __name__ == "__main__":
    main()
