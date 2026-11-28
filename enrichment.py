"""Enrichissement mock (Partie D du TP).

NB : l'option AbuseIPDB du sujet n'est pas implémentée ici.
"""


def enrich_mock(summary: list[dict]) -> list[dict]:
    """Ajoute un score de réputation fictif basé sur le compteur.

    Logique volontairement simple pour le TP :
      - count >= 20  -> high_risk
      - count >= 5   -> suspicious
      - count <  5   -> low
    """
    for item in summary:
        if item["count"] >= 20:
            item["reputation"], item["score"] = "high_risk", 90
        elif item["count"] >= 5:
            item["reputation"], item["score"] = "suspicious", 60
        else:
            item["reputation"], item["score"] = "low", 20
        item["enriched"] = True
    return summary
