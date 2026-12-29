"""Alertes Orca : nouveautes critical/high, etat propre, jamais le score de veille."""
from __future__ import annotations

import json
from pathlib import Path

import veille

COMMIT = "a" * 40


def record(**change):
    valeur = {
        "id": "2026-12-20-demo-agent",
        "date": "2026-12-20",
        "kind": "incident", "confidence": "A", "disputed": False,
        "ai_involvement": "confirmed", "severity": "high", "real_harm": True,
        "title": "Un agent IA a exfiltre des donnees",
        "summary": "Un agent a lu une instruction cachee puis a envoye un secret.",
        "path": "incidents/2026-12/2026-12-20-demo-agent.md",
        "sources": [{"label": "Source primaire", "url": "https://example.org/preuve"}],
        "type": ["EXFIL"],
    }
    valeur.update(change)
    return valeur


def article(**change):
    return veille._orca_article(record(**change), COMMIT, "2026.11")


def test_alertes_orca_amorce_sans_envoi_et_ne_garde_que_le_qualifiant(monkeypatch):
    critiques = article(id="2026-12-20-critique", path="incidents/2026-12/2026-12-20-critique.md",
                        severity="critical", title="Critique")
    hautes = article(id="2026-12-20-haute", path="incidents/2026-12/2026-12-20-haute.md",
                     severity="high", title="Haute")
    moyennes = article(id="2026-12-20-moyenne", path="incidents/2026-12/2026-12-20-moyenne.md",
                       severity="medium", title="Moyenne")
    basses = article(id="2026-12-20-basse", path="incidents/2026-12/2026-12-20-basse.md",
                     severity="low", title="Basse")
    fiches = [critiques, hautes, moyennes, basses]
    monkeypatch.setattr(veille, "_lire_orca",
                        lambda session: (fiches, "2026.11", COMMIT, None))
    monkeypatch.setattr(veille, "load_orca_alert_state", lambda: ({}, False))

    nouvelles, etat, erreur = veille.collecter_orca_alertes(object())

    assert erreur is None and nouvelles == []
    assert etat["initial"] is True
    assert set(etat["vus"]) == {critiques.orca["id"], hautes.orca["id"]}


def test_alertes_orca_seulement_les_nouveautes_ou_les_fiches_modifiees(monkeypatch):
    critique = article(id="2026-12-20-critique", path="incidents/2026-12/2026-12-20-critique.md",
                       severity="critical", title="Critique")
    haute = article(id="2026-12-20-haute", path="incidents/2026-12/2026-12-20-haute.md",
                    severity="high", title="Haute")
    moyenne = article(id="2026-12-20-moyenne", path="incidents/2026-12/2026-12-20-moyenne.md",
                      severity="medium", title="Moyenne")
    fiches = [critique, haute, moyenne]
    etat_connu = {critique.orca["id"]: critique.orca["hash"],
                  haute.orca["id"]: haute.orca["hash"]}
    monkeypatch.setattr(veille, "_lire_orca",
                        lambda session: (fiches, "2026.11", COMMIT, None))
    monkeypatch.setattr(veille, "load_orca_alert_state", lambda: (dict(etat_connu), True))

    nouvelles, etat, erreur = veille.collecter_orca_alertes(object())

    assert erreur is None and nouvelles == [] and etat["initial"] is False

    # Une correction Orca change l'empreinte : la fiche redevient une alerte.
    corrigee = article(id="2026-12-20-critique", path="incidents/2026-12/2026-12-20-critique.md",
                       severity="critical", title="Critique", summary="Resume corrige.")
    monkeypatch.setattr(veille, "_lire_orca",
                        lambda session: ([corrigee], "2026.11", COMMIT, None))
    nouvelles, etat, erreur = veille.collecter_orca_alertes(object())
    assert erreur is None and [a.orca["id"] for a in nouvelles] == ["2026-12-20-critique"]

    # Une fiche nouvelle critical/high passe ; une moyenne ne passe jamais.
    nouvelle = article(id="2026-12-20-nouvelle", path="incidents/2026-12/2026-12-20-nouvelle.md",
                       severity="high", title="Nouvelle")
    monkeypatch.setattr(veille, "_lire_orca",
                        lambda session: ([corrigee, nouvelle], "2026.11", COMMIT, None))
    monkeypatch.setattr(veille, "load_orca_alert_state", lambda: (dict(etat["vus"]), True))
    nouvelles, etat, erreur = veille.collecter_orca_alertes(object())
    assert [a.orca["id"] for a in nouvelles] == ["2026-12-20-nouvelle"]


def test_le_message_alerte_orca_est_echappe_et_garde_l_attribution():
    critique = article(
        title="Alerte <script>demo</script>", summary="Resume <img src=x onerror=alert(1)>",
        severity="critical")

    sujet, html, texte = veille.render_alert_orca([critique], remaining=2)

    assert sujet.startswith("🧠 AI alert: ")
    assert "Alerte &lt;script&gt;demo&lt;/script&gt;" in html
    assert "<script>demo</script>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "Orca AI Incident Archive (CC BY 4.0)" in html
    assert "severity critical" in html and "confidence A" in html
    assert "https://example.org/preuve" in html
    assert "Source primaire" in html
    assert "score ≥" not in html and "score ≥" not in texte
    assert "2 more AI alert(s)" in texte

    chat = veille.message_alerte_orca([critique], reste=1)
    assert chat.splitlines()[0] == "🚨 New AI security alerts"
    assert "severity critical" in chat and "CC BY 4.0" in chat
    assert "score 0" not in chat and "+1 more in the next alert" in chat
    assert chat.splitlines()[-1] == "Source: Orca AI Incident Archive (CC BY 4.0)"


def test_le_chat_orca_plafonne_a_trois_lignes_et_garde_l_attribution(monkeypatch):
    articles = [
        article(id=f"2026-12-20-agent-{i}",
                path=f"incidents/2026-12/2026-12-20-agent-{i}.md",
                severity="critical", title=f"Agent {i}")
        for i in range(4)
    ]
    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES",
                        lambda url: "https://is.gd/aqoQ8h")

    chat = veille.message_alerte_orca(articles, reste=2)
    lignes = chat.splitlines()

    assert lignes[0] == "🚨 New AI security alerts"
    assert sum(1 for ligne in lignes if ligne.startswith("- AI ")) == 3
    assert lignes[-4:-2] == ["+1 more on the page", "+2 more in the next alert"]
    assert lignes[-2] == "Details: https://is.gd/aqoQ8h"
    assert lignes[-1] == "Source: Orca AI Incident Archive (CC BY 4.0)"


def _alerte_orca_isolee(monkeypatch, orca_article):
    """Neutralise la collecte ordinaire : le chemin de livraison Orca seul reste."""
    monkeypatch.setattr(veille, "validate_config", lambda smtp_requis=True: {})
    monkeypatch.setattr(veille, "load_alert_state", lambda: (["deja-vu"], True))
    monkeypatch.setattr(veille, "create_session", object)
    monkeypatch.setattr(veille, "demarrer_budget", lambda: None)
    monkeypatch.setattr(veille, "sources_alerte", lambda: [])
    monkeypatch.setattr(veille, "collecter_apis", lambda *a, **k: [])
    monkeypatch.setattr(veille, "fetch_mirage_stats", lambda session: {})
    monkeypatch.setattr(veille, "enrich_with_mirage", lambda groupes, stats: None)
    monkeypatch.setattr(veille, "enrich_with_circl", lambda groupes, stats: None)
    monkeypatch.setattr(veille, "fetch_circl_sightings", lambda session: {})
    monkeypatch.setattr(veille, "open_db", lambda: None)
    monkeypatch.setattr(veille, "record_source_results", lambda conn, resultats: None)
    monkeypatch.setattr(veille, "load_cvss_cache", lambda conn: {})
    monkeypatch.setattr(veille, "load_products", lambda conn: {})
    monkeypatch.setattr(veille, "enrich", lambda *a, **k: None)
    monkeypatch.setattr(veille, "group_articles", lambda resultats: ({}, []))
    monkeypatch.setattr(veille, "dedupe_ransomware", lambda resultats: resultats)
    monkeypatch.setattr(veille, "preselect", lambda groupes, connus: {})
    monkeypatch.setattr(veille, "choose_alerts", lambda candidats, connus: [])
    monkeypatch.setattr(veille, "collecter_orca_alertes", lambda session: (
        [orca_article],
        {"vus": {orca_article.orca["id"]: orca_article.orca["hash"]},
         "anciens": {"deja": "x"}, "initial": False},
        None,
    ))
    monkeypatch.setattr(veille, "message_alerte_orca", lambda envoi, reste: "alerte orca")
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [])


def test_main_alert_envoie_une_alerte_orca_meme_sans_major(monkeypatch):
    critique = article(id="2026-12-20-critique", path="incidents/2026-12/2026-12-20-critique.md",
                       severity="critical", title="Critique")
    _alerte_orca_isolee(monkeypatch, critique)
    courriels = []
    monkeypatch.setattr(veille, "send_email",
                        lambda config, sujet, html, texte: courriels.append((sujet, html, texte)))
    monkeypatch.setattr(veille, "save_alert_state", lambda *a: None)
    etats = []
    monkeypatch.setattr(veille, "save_orca_alert_state", lambda vus: etats.append(dict(vus)))

    assert veille.main_alert() == 0

    assert len(courriels) == 1 and courriels[0][0].startswith("🧠 AI alert")
    assert "Critique" in courriels[0][1]
    assert etats == [{"deja": "x", critique.orca["id"]: critique.orca["hash"]}]
    historique = json.loads(Path(veille.ALERT_HISTORY_FILE).read_text(encoding="utf-8"))
    assert historique["alertes"][0]["type"] == "ai"
    assert historique["alertes"][0]["id"] == f"ai:{critique.orca['id']}"


def test_une_alerte_orca_non_livree_n_est_pas_memorisee(monkeypatch):
    critique = article(id="2026-12-20-critique", path="incidents/2026-12/2026-12-20-critique.md",
                       severity="critical", title="Critique")
    _alerte_orca_isolee(monkeypatch, critique)
    monkeypatch.setattr(veille, "ALERT_MAIL", False)
    monkeypatch.setattr(veille, "_cibles_webhooks",
                        lambda: [{"type": "slack", "url": "https://exemple.example/hook"}])
    monkeypatch.setattr(veille, "poster_alertes", lambda texte, **options: 0)
    monkeypatch.setattr(veille, "save_alert_state", lambda *a: None)
    etats = []
    monkeypatch.setattr(veille, "save_orca_alert_state", lambda vus: etats.append(dict(vus)))

    assert veille.main_alert() == 1
    assert etats == []
    assert not Path(veille.ALERT_HISTORY_FILE).exists()
