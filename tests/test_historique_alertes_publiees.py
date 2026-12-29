"""Historique public des alertes livrées : forme, liens sûrs, plafond et type IA."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import veille


def _article(*, title="CVE-2026-1234: Exemple critique", link="https://example.test/avis",
             orca=False):
    infos = {}
    if orca:
        infos = {
            "id": "2026-12-21-exemple", "severity": "critical", "hash": "h",
            "sources": [
                {"label": "Source primaire", "url": "https://example.test/preuve"},
                {"label": "Lien interdit", "url": "javascript:alert(1)"},
            ],
        }
    return veille.Article(
        source="Orca AI Incident Archive" if orca else "CERT-FR", title=title, link=link,
        date=datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc), detail="Résumé.",
        score=18, severity="critical", cves=("CVE-2026-1234",),
        also_covered=[("The Hacker News", "https://example.test/autre"),
                      ("Lien interdit", "javascript:alert(1)")],
        orca=infos,
    )


def test_une_alerte_livree_est_ecrite_avec_ses_faits_et_liens_surs(tmp_path, monkeypatch):
    cible = tmp_path / "alertes_publiees.json"
    monkeypatch.setattr(veille, "ALERT_HISTORY_FILE", str(cible))
    moment = datetime(2026, 12, 21, 12, 34, 56, tzinfo=timezone.utc)

    assert veille.enregistrer_alertes_publiees(
        [_article(title="CVE-2026-1234:  Deux   espaces\n")], moment=moment)

    donnees = json.loads(cible.read_text(encoding="utf-8"))
    assert donnees["version"] == veille.ALERT_HISTORY_VERSION == 1
    assert donnees["alertes"][0] == {
        "id": "cve:CVE-2026-1234",
        "type": "cyber",
        "publiee_le": "2026-12-21T12:34:56+00:00",
        "titre": "CVE-2026-1234: Deux espaces",
        "resume": "Résumé.",
        "source": "CERT-FR",
        "score": 18,
        "gravite": "critical",
        "cves": ["CVE-2026-1234"],
        "lien": "https://example.test/avis",
        "autres": [{"source": "The Hacker News", "lien": "https://example.test/autre"}],
    }


def test_une_alerte_ia_garde_sa_gravite_propre_et_ses_sources(tmp_path, monkeypatch):
    cible = tmp_path / "alertes_publiees.json"
    monkeypatch.setattr(veille, "ALERT_HISTORY_FILE", str(cible))
    moment = datetime(2026, 12, 21, 12, 34, tzinfo=timezone.utc)

    assert veille.enregistrer_alertes_publiees(
        [_article(orca=True, title="Incident IA <script>x</script>")], kind="ai", moment=moment)

    alerte = json.loads(cible.read_text(encoding="utf-8"))["alertes"][0]
    assert alerte["type"] == "ai" and alerte["id"] == "ai:2026-12-21-exemple"
    assert alerte["score"] is None and alerte["gravite"] == "critical"
    assert alerte["autres"] == [{"source": "Source primaire", "lien": "https://example.test/preuve"}]


def test_les_liens_invalides_ne_sont_pas_publies(tmp_path, monkeypatch):
    cible = tmp_path / "alertes_publiees.json"
    monkeypatch.setattr(veille, "ALERT_HISTORY_FILE", str(cible))

    assert veille.enregistrer_alertes_publiees([_article(link="javascript:alert(1)")])

    alerte = json.loads(cible.read_text(encoding="utf-8"))["alertes"][0]
    assert alerte["lien"] is None
    assert all(item["lien"].startswith("https://") for item in alerte["autres"])


def test_l_historique_est_borne_aux_alertes_les_plus_recentes(tmp_path, monkeypatch):
    cible = tmp_path / "alertes_publiees.json"
    monkeypatch.setattr(veille, "ALERT_HISTORY_FILE", str(cible))
    monkeypatch.setattr(veille, "ALERT_HISTORY_MAX", 2)

    for index in range(3):
        veille.enregistrer_alertes_publiees([_article(title=f"Alerte {index}")])

    alertes = json.loads(cible.read_text(encoding="utf-8"))["alertes"]
    assert [a["titre"] for a in alertes] == ["Alerte 1", "Alerte 2"]


def test_un_historique_corrompu_est_remplace_sans_faire_echouer_l_alerte(tmp_path, monkeypatch):
    cible = tmp_path / "alertes_publiees.json"
    cible.write_text("{tronque", encoding="utf-8")
    monkeypatch.setattr(veille, "ALERT_HISTORY_FILE", str(cible))

    assert veille.enregistrer_alertes_publiees([_article()])
    assert len(json.loads(cible.read_text(encoding="utf-8"))["alertes"]) == 1


def test_ecrire_l_historique_sans_dossier_echoue_proprement(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(veille, "ALERT_HISTORY_FILE",
                        str(tmp_path / "dossier" / "absent" / "alertes.json"))
    with caplog.at_level("WARNING"):
        assert not veille.enregistrer_alertes_publiees([_article()])
    assert "historique public" in caplog.text
