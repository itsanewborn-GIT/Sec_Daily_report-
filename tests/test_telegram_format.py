"""Le composeur Telegram est detaille et reserve a Telegram."""
from __future__ import annotations

from datetime import datetime, timezone

import veille


def _article():
    return veille.Article(
        source="GitHub Advisory", title="CVE-2026-12345: Exemple d'injection @admin",
        link="https://example.test/avis", date=datetime(2026, 12, 27, 9, tzinfo=timezone.utc),
        score=16, severity="🔴", cvss=9.8, epss=0.5, product="Acme Exemple",
        detail="Une description factuelle courte.", cves=("CVE-2026-12345",),
        also_covered=[("NVD", "https://nvd.nist.gov/vuln/detail/CVE-2026-12345")],
    )


def test_le_message_telegram_est_structure_et_lisible_sans_markdown():
    texte = veille.messages_alerte_telegram([_article()])[0]
    assert texte.startswith("🚨 SecDailyBrief — Alerte critique\n\n")
    for attendu in ("CVE-2026-12345", "Produit : Acme Exemple", "CVSS 9.8",
                    "EPSS 50 %", "score 16", "Publié : 2026-12-27",
                    "Une description factuelle courte.", "Sources : GitHub Advisory · NVD",
                    "Détail : https://"):
        assert attendu in texte
    assert "@admin" not in texte             # mention neutralisee par largeur nulle
    assert "<b>" not in texte and len(texte) <= 4000


def test_telegram_recoit_son_texte_les_autres_le_compact(monkeypatch):
    envois = []
    monkeypatch.setattr(veille, "_poster_webhook_detail", lambda url, charge: (
        envois.append((url, charge)), (200, "", "delivered"))[1])
    cibles = [(1, {"type": "slack", "url": "https://hooks.slack.com/x"}),
              (2, {"type": "discord", "url": "https://discord.com/api/webhooks/y"}),
              (3, {"type": "telegram", "token": "JETON", "chat": "42"})]
    detail = veille.messages_alerte_telegram([_article()])
    assert veille.poster_alertes("🚨 New #Cybersecurity alerts\ncompact", cibles=cibles,
                                 textes_telegram=detail) == 3
    par_url = dict(envois)
    assert par_url["https://hooks.slack.com/x"]["text"].endswith("compact")
    assert par_url["https://discord.com/api/webhooks/y"]["content"].endswith("compact")
    telegram = par_url["https://api.telegram.org/botJETON/sendMessage"]["text"]
    assert telegram.startswith("🚨 SecDailyBrief") and "CVE : CVE-2026-12345" in telegram
