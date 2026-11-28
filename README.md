# TP Wazuh : automatisation et enrichissement des alertes

Pipeline : détection → parsing → agrégation → enrichissement → notification → décision humaine.

Le script lit un export d'alertes Wazuh (`alerts.json`), regroupe les événements par IP source
et par fenêtre de temps, ajoute un score de réputation fictif, génère des rapports CSV/JSON
et notifie en console et par webhook.

## Prérequis
- Python 3.9 ou plus récent
- Un extrait d'alertes Wazuh (JSON ou NDJSON), par exemple `samples/alerts_sample.json`

## Installation
```bash
python3 -m pip install --user -r requirements.txt
```
(Si `pip3` est introuvable, `python3 -m pip` fonctionne comme module.)

## Utilisation
```bash
python3 main.py -i samples/alerts_sample.json -w 60 -t 5
python3 main.py -i samples/alerts_sample.json -w 60 -t 3 --webhook http://localhost:8080
```

Arguments :
- `-i` : fichier d'alertes (JSON array ou NDJSON), obligatoire
- `-w` : taille de la fenêtre en minutes (défaut 60)
- `-t` : seuil de notification (défaut 5)
- `--webhook` : URL de test (webhook.site, `receiver.py` en local…)

Pour tester le webhook en local, dans un premier terminal : `python3 receiver.py`,
dans un second : la commande ci-dessus avec `--webhook http://localhost:8080`.

## Extraire un échantillon sur le manager Wazuh
```bash
sudo grep -E '"id":"(5710|5712|5503)"' /var/ossec/logs/alerts/alerts.json | tail -n 60 > alerts_sample.json
sudo chown $USER alerts_sample.json
```

## Structure
- `parser.py` : chargement JSON/NDJSON + extraction des champs (timestamp, rule_id, severity, host, src_ip…)
- `aggregator.py` : regroupement par (src_ip, fenêtre), calcul count / sévérité max / hôtes / règles
- `enrichment.py` : score de réputation fictif (high_risk / suspicious / low)
- `reporter.py` : export CSV + JSON dans `reports/`
- `notifier.py` : résumé console + POST webhook (erreur réseau gérée)
- `receiver.py` : récepteur de webhook local pour les tests
- `main.py` : point d'entrée
- `active-response/audit_ar.py` : script Active Response d'audit (voir ci-dessous)
- `REFLEXION.md` : réflexion sur les limites de l'automatisation

## Sorties
- `reports/alert_summary_<timestamp>.csv`
- `reports/alert_summary_<timestamp>.json`

## Active Response (semi-automatique, partie F)
`active-response/audit_ar.py` reçoit l'alerte, journalise dans `/var/ossec/logs/ar_audit.log`
et **n'exécute aucun blocage** : il écrit `BLOCK_PROPOSED` (niveau ≥ 10), `SKIP_PROTECTED` (réseau protégé)
ou `OBSERVE`. Installation sur le manager :
```bash
sudo cp active-response/audit_ar.py /var/ossec/active-response/bin/
sudo chown root:wazuh /var/ossec/active-response/bin/audit_ar.py
sudo chmod 750 /var/ossec/active-response/bin/audit_ar.py
```
Puis ajouter **à l'intérieur de `<ossec_config>`** de `/var/ossec/etc/ossec.conf` :
```xml
<command>
  <name>audit-ar</name>
  <executable>audit_ar.py</executable>
  <timeout_allowed>no</timeout_allowed>
</command>
<active-response>
  <command>audit-ar</command>
  <location>server</location>
  <rules_id>5710,5712</rules_id>
</active-response>
```
Valider (`/var/ossec/bin/wazuh-analysisd -t`) et redémarrer `wazuh-manager`.

## Limites connues
- Le score de réputation est calculé à partir du compteur : il n'apporte pas d'information externe.
  L'enrichissement réel (AbuseIPDB) n'est pas implémenté.
- Les alertes sans IP source (par exemple rootcheck, règle 510, qui détecte des fichiers) sont ignorées.
  Ce sont souvent des faux positifs sur une machine de pentest comme Kali.
- Pas d'idempotence complète : sans identifiant unique d'événement, une relance recrée un rapport
  et une notification pour les mêmes alertes.
- Fenêtres de temps fixes : une attaque à cheval sur deux fenêtres est coupée en deux groupes.
- Ne jamais publier de secrets (`.env`, clés d'API, URL de webhook privée).
