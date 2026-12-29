"""NÚKIB reste hors collecte tant que droits et flux mixte ne sont pas tranchés."""
from pathlib import Path

import feedparser

import veille


NOM = "NÚKIB – Portail (Tchéquie)"


def test_nukib_est_catalogue_en_observation_desactivee(monkeypatch):
    source = next(s for s in veille.RSS_SOURCES if s["name"] == NOM)
    assert source["url"] == "https://portal.nukib.gov.cz/rss.xml"
    assert source["country"] == "CZ"
    assert source["disabled"] is True and source["observation"] is True
    assert NOM not in {s["name"] for s in veille.sources_alerte()}
    assert all(s["name"] != NOM for s in veille.ALERT_SOURCES if not s.get("disabled"))

    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.delenv("VULNCHECK_API_KEY", raising=False)
    veille._initialiser_outcomes()
    assert veille.SOURCE_OUTCOMES[NOM].etat == "desactivee"
    assert NOM not in veille.SOURCES_TENTEES


def test_la_fixture_hors_ligne_exerce_le_parseur_et_non_la_collecte():
    chemin = Path(__file__).parent / "fixtures" / "nukib_portal.xml"
    flux = feedparser.parse(chemin.read_bytes())

    assert flux.bozo == 0 and not flux.get("bozo_exception")
    assert len(flux.entries) == 3
    assert all(entry.get("link") for entry in flux.entries)
    assert flux.entries[0]["published_parsed"][:3] == (2026, 12, 21)
    titres = " ".join(entry.title for entry in flux.entries).lower()
    assert "zranitelnost" in titres and "ransomware" in titres and "konference" in titres
