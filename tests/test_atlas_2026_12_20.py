"""MITRE ATLAS 2026.11 : classement par mots-cles des fiches Orca (affichage seulement)."""
from __future__ import annotations

import veille

COMMIT = "a" * 40


def record(**change):
    valeur = {
        "id": "2026-12-20-atlas-demo",
        "date": "2026-12-20",
        "kind": "vulnerability", "confidence": "A", "disputed": False,
        "ai_involvement": "confirmed", "severity": "high", "real_harm": True,
        "title": "Un assistant lit un document hostile",
        "summary": "The attacker uses indirect prompt injection in a web page.",
        "path": "incidents/2026-12/2026-12-20-atlas-demo.md",
        "sources": [{"label": "Source primaire", "url": "https://example.org/preuve"}],
        "type": ["IPI"],
    }
    valeur.update(change)
    return valeur


def test_detect_atlas_par_mots_cles():
    assert "AML.T0051" in veille.detect_atlas("an indirect prompt injection in a document")
    assert "AML.T0054" in veille.detect_atlas("the jailbreak bypasses the model policy")
    assert "AML.T0088" in veille.detect_atlas("a deepfake video of the CEO")
    assert veille.detect_atlas("an ordinary vulnerability note") == ()
    assert veille.ATLAS_VERSION == "2026.11"
    # Chaque identifiant porte un nom et au moins un mot-cle.
    assert set(veille.ATLAS_MAP) <= set(veille.ATLAS_TECHNIQUES)
    assert all(veille.ATLAS_MAP.values())


def test_une_fiche_orca_porte_sa_classification_atlas_et_l_affiche():
    article = veille._orca_article(record(), COMMIT, "2026.11")
    assert article is not None
    assert article.atlas == ("AML.T0051",)
    assert "ATLAS AML.T0051 LLM Prompt Injection" in veille._qualifiers(article)

    groupe = {veille.SOURCE_ORCA: [article]}
    html = veille.render_html(groupe, [], stats=None, reminders=None, vendors=None)
    texte = veille.render_text(groupe, [], stats=None, reminders=None, vendors=None)
    assert "ATLAS AML.T0051 LLM Prompt Injection" in html
    assert "ATLAS AML.T0051 LLM Prompt Injection" in texte

    sujet, html_alerte, texte_alerte = veille.render_alert_orca([article], 0)
    assert "AML.T0051 LLM Prompt Injection" in html_alerte
    assert "AML.T0051 LLM Prompt Injection" in texte_alerte


def test_atlas_ne_touche_ni_le_score_ni_les_articles_hors_orca():
    from datetime import datetime, timezone

    article = veille._orca_article(record(), COMMIT, "2026.11")
    assert article.score == 0 and article.severity == ""
    ordinaire = veille.Article(
        source="X", title="Ordinary note about a prompt injection",
        link="https://example.org/x", date=datetime.now(timezone.utc))
    assert ordinaire.atlas == ()
    assert "ATLAS" not in veille._qualifiers(ordinaire)
