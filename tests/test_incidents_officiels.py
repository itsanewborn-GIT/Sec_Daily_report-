"""Divulgations officielles d'incident : sources, filtre et exclusion du seuil."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from email.utils import formatdate
from pathlib import Path

import veille


def _xml(items: list[tuple[str, str, str]]) -> bytes:
    corps = []
    for titre, lien, description in items:
        corps.append(
            "<item>"
            f"<title>{titre}</title>"
            f"<link>{lien}</link>"
            f"<description>{description}</description>"
            f"<pubDate>{formatdate((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp(), usegmt=True)}</pubDate>"
            "</item>"
        )
    return (
        "<?xml version='1.0' encoding='utf-8'?>"
        "<rss version='2.0'><channel><title>t</title>"
        + "".join(corps)
        + "</channel></rss>"
    ).encode("utf-8")


def test_les_sources_officielles_entrent_dans_le_mode_alerte():
    noms = {source["name"] for source in veille.sources_alerte()}
    for attendu in ("Google Security Blog", "Microsoft Security", "AWS Security Blog",
                    "Apple Security Research", "OpenAI News"):
        assert attendu in noms
        assert attendu in veille.OFFICIAL_INCIDENT_SOURCES
    assert veille.SOURCE_EDGAR in veille.OFFICIAL_INCIDENT_SOURCES
    assert any(source["name"] == "OpenAI News"
               and source["url"] == "https://openai.com/news/rss.xml"
               for source in veille.RSS_SOURCES)
    # SEC EDGAR n'est plus un flux RSS : `getcurrent` ne rend que 1 h 28 de dépôts (mesure du
    # 1er janvier 2027), donc la source est lue par un collecteur à plage de dates. Le mode
    # alerte l'atteint par `collecter_apis`, comme Siemens, pas par `sources_alerte()`.
    assert not any(source["name"] == veille.SOURCE_EDGAR for source in veille.RSS_SOURCES)
    assert veille.SOURCE_EDGAR in veille.EXTRA_SOURCE_NAMES
    assert callable(veille.collect_edgar_item_105)


def test_une_divulgation_officielle_est_reconnue_et_les_conseils_ne_le_sont_pas():
    assert veille._est_divulgation_incident_officielle(
        "Google Security Blog",
        "Unauthorized exfiltration from a testing environment",
        "Security teams recently identified unauthorized external access.")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We experienced a security incident affecting our cloud environment", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We identified a security incident", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We have identified a security incident", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We identified a major security incident", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We have been investigating a serious cyberattack", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We've detected unauthorized access", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We are investigating a ransomware attack", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We've been investigating a serious cyberattack", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We\u2019ve been investigating a serious cyberattack", "")
    assert veille._est_divulgation_incident_officielle(
        "Microsoft Security", "We are investigating a cyberattack affecting our systems", "")
    assert veille._est_divulgation_incident_officielle(
        "Google Security Blog", "Security incident at Google", "")
    assert veille._est_divulgation_incident_officielle(
        "Google Security Blog", "Cyberattack on Google Cloud", "")
    for titre in (
            "Bringing real-time security oversight to AI agents",
            "Our latest fraud and scams advisory",
            "Cybersecurity tips and tools to keep you safe online",
            "How we got Gemini back to the frontier",
            "How to respond to a security incident",
            "Best practices to stop a cyberattack",
            "We identified ransomware attacks against healthcare providers",
            "Prevent unauthorized access to your cloud accounts",
            "How to detect unauthorized access in your environment",
            "Security best practices for preventing unauthorized access",
            "Unauthorized access: what to do next",
            "5 steps to prevent data exfiltration",
            "Exfiltration prevention for security teams",
            "Compromised account guidance",
            "Guides to detect unauthorized access in your environment",
            "How-to detect unauthorized access in your environment"):
        assert not veille._est_divulgation_incident_officielle(
            "Google Security Blog", titre, "Security teams share advice."), titre
    assert not veille._est_divulgation_incident_officielle(
        "Google Security Blog", "Security incident at a third-party provider", "")
    assert not veille._est_divulgation_incident_officielle(
        "Google Security Blog", "Security incident at Google's third-party provider", "")
    assert not veille._est_divulgation_incident_officielle(
        "Microsoft Security", "Security incident at Microsoft customers", "")
    assert not veille._est_divulgation_incident_officielle(
        "Google Security Blog", "Security incident at Google vendors", "")
    assert not veille._est_divulgation_incident_officielle(
        "BleepingComputer", "Unauthorized exfiltration from a testing environment", "")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Item 1.05: Material Cybersecurity Incidents")
    assert not veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Item 2.02: Results of Operations, EPS $1.05 per share")
    assert not veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Item 2.02: No material cybersecurity incident")
    assert not veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Item 2.02: Non-material cybersecurity incident")
    assert not veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Item 1.05: No material cybersecurity incident")
    assert not veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "There was no Item 1.05 material cybersecurity incident")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Material Cybersecurity Incident")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Material  Cybersecurity  Incident")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "No material cybersecurity incident was identified. "
        "A material cybersecurity incident later occurred")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "No data was exfiltrated, but a material cybersecurity incident occurred")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Although no ransomware was involved, a material cybersecurity incident occurred")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "No material cybersecurity incident was identified. A filing under Item 1.05 follows.")
    assert veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Item 2.02: No material cybersecurity incident. Item 1.05 was filed")
    assert not veille._est_divulgation_incident_officielle(
        "SEC EDGAR 8-K (Item 1.05)", "8-K - Current report",
        "Material cybersecurity incident was not identified")


def test_en_mode_alerte_les_sources_officielles_ne_gardent_que_les_incidents(monkeypatch):
    xml = _xml([
        ("Unauthorized exfiltration from a testing environment",
         "https://blog.google/innovation-and-ai/technology/safety-security/unauthorized-exfiltration-testing-environment/",
         "Security teams recently identified unauthorized external access."),
        ("Our latest fraud and scams advisory",
         "https://blog.google/innovation-and-ai/technology/safety-security/fraud-scams-advisory-december-2026/",
         "An overview from Google's trust and safety teams."),
    ])
    monkeypatch.setattr(veille, "ALERT_MODE", True)
    monkeypatch.setattr(veille, "fetch_feed", lambda *a, **k: veille.CorpsLu(
        "https://blog.google/innovation-and-ai/technology/safety-security/rss/", xml))
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "Google Security Blog")

    articles, erreur = veille.collect_rss(
        object(), source, datetime.now(timezone.utc) - timedelta(days=1), set())

    assert erreur is None
    assert [a.title for a in articles] == [
        "Unauthorized exfiltration from a testing environment"]
    assert articles[0].incident_officiel is True


def test_en_mode_quotidien_la_source_officielle_garde_aussi_ses_autres_billets(monkeypatch):
    xml = _xml([
        ("Unauthorized exfiltration from a testing environment",
         "https://blog.google/innovation-and-ai/technology/safety-security/unauthorized-exfiltration-testing-environment/",
         "Security teams recently identified unauthorized external access."),
        ("Our latest fraud and scams advisory",
         "https://blog.google/innovation-and-ai/technology/safety-security/fraud-scams-advisory-december-2026/",
         "An overview from Google's trust and safety teams."),
    ])
    monkeypatch.setattr(veille, "ALERT_MODE", False)
    monkeypatch.setattr(veille, "fetch_feed", lambda *a, **k: veille.CorpsLu(
        "https://blog.google/innovation-and-ai/technology/safety-security/rss/", xml))
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "Google Security Blog")

    articles, erreur = veille.collect_rss(
        object(), source, datetime.now(timezone.utc) - timedelta(days=1), set())

    assert erreur is None
    assert len(articles) == 2
    par_titre = {a.title: a for a in articles}
    assert par_titre["Unauthorized exfiltration from a testing environment"].incident_officiel is True
    assert par_titre["Our latest fraud and scams advisory"].incident_officiel is False


def test_un_incident_officiel_sous_le_seuil_est_presente_et_alerte():
    article = veille.Article(
        source="Google Security Blog",
        title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/innovation-and-ai/technology/safety-security/unauthorized-exfiltration-testing-environment/",
        date=datetime.now(timezone.utc),
        score=5,
        severity="🟠",
        incident_officiel=True,
    )
    ordinaire = veille.Article(
        source="Google Security Blog",
        title="Un billet ordinaire",
        link="https://blog.google/innovation-and-ai/technology/safety-security/exemple/",
        date=datetime.now(timezone.utc),
        score=5,
        severity="🟠",
    )
    groupes = {"Google Security Blog": [article, ordinaire]}

    gardes = veille.preselect(groupes, set())
    assert gardes == {"Google Security Blog": [article]}
    assert veille.choose_alerts(gardes, set()) == [article]


def test_le_collecteur_edgar_ne_garde_que_les_depots_qui_declarent_l_item_105(monkeypatch):
    """`items` tranche, le résumé ne devine plus.

    Le flux `getcurrent` obligeait à chercher « item 1.05 » dans un résumé : « EPS $1.05 par
    action » et « no material cybersecurity incident » demandaient des règles de texte. La
    recherche plein texte rend une liste de dépôts, et `items` dit lesquels déclarent
    réellement la rubrique 1.05. Une entrée peut néanmoins ressortir parce qu'un **exhibit**
    mentionne l'item : mesuré le 1er janvier 2027, le dépôt de Soluna Holdings du 17/12
    (items 1.01, 3.02, 8.01, 9.01) apparaissait ainsi, et il doit sortir du lot.
    """
    jour = (datetime.now(timezone.utc) - timedelta(hours=6)).date().isoformat()

    def depot(accession, societe, items, fichier="doc.htm", forme="8-K", type_fichier="8-K"):
        return {"_id": f"{accession}:{fichier}",
                "_source": {"ciks": ["0000000001"], "adsh": accession,
                            "display_names": [f"{societe}  (CIK 0000000001)"],
                            "file_date": jour, "form": forme,
                            "file_type": type_fichier, "items": items}}

    charge = {"hits": {"total": {"value": 4, "relation": "eq"}, "hits": [
        depot("0000000001-26-000001", "Example Corp", ["1.05"]),
        depot("0000000001-26-000002", "EPS Corp", ["2.02"]),
        depot("0000000001-26-000003", "Negation Corp", ["2.02"]),
        depot("0000000001-26-000004", "Exhibit Corp", ["1.01", "9.01"],
              fichier="ex10-1.htm", type_fichier="EX-10.1"),
    ]}}

    class Reponse:
        status_code = 200
        url = veille.EDGAR_RECHERCHE

        def raise_for_status(self):
            return None

        def iter_content(self, chunk_size=1):
            return iter([json.dumps(charge).encode("utf-8")])

        def close(self):
            return None

    class Session:
        def get(self, url, timeout=None, headers=None, stream=None, **kwargs):
            return Reponse()

    articles, erreur = veille.collect_edgar_item_105(
        Session(), datetime.now(timezone.utc) - timedelta(days=1))

    assert erreur is None
    assert [a.title.split(" — ")[0] for a in articles] == ["Example Corp"]
    assert articles[0].source == veille.SOURCE_EDGAR
    assert articles[0].incident_officiel
    assert "Items" not in articles[0].detail and "EX-10.1" not in articles[0].detail


def test_un_doublon_de_lien_ne_perd_pas_le_drapeau_officiel():
    premier = veille.Article(
        source="Ransomware.live", title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example", date=datetime.now(timezone.utc), score=4)
    officiel = veille.Article(
        source="Google Security Blog", title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example", date=datetime.now(timezone.utc), score=5,
        incident_officiel=True)

    groupes, _ = veille.group_articles([([premier], None), ([officiel], None)])

    conserves = [a for articles in groupes.values() for a in articles]
    assert len(conserves) == 1
    assert conserves[0] is premier
    assert conserves[0].incident_officiel is True


def test_en_mode_alerte_le_doublon_de_lien_garde_la_copie_officielle(monkeypatch):
    tiers = veille.Article(
        source="Ransomware.live (victims)",
        title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example", date=datetime.now(timezone.utc), score=4)
    officiel = veille.Article(
        source="Google Security Blog",
        title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example", date=datetime.now(timezone.utc), score=5,
        incident_officiel=True)
    monkeypatch.setattr(veille, "ALERT_MODE", True)

    groupes, _ = veille.group_articles(
        [([tiers], None), ([officiel], None)])

    conserves = [a for articles in groupes.values() for a in articles]
    assert len(conserves) == 1
    assert conserves[0] is officiel
    assert conserves[0].source == "Google Security Blog"


def test_en_mode_quotidien_le_doublon_de_lien_garde_son_ordre(monkeypatch):
    tiers = veille.Article(
        source="Ransomware.live (victims)",
        title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example", date=datetime.now(timezone.utc), score=4)
    officiel = veille.Article(
        source="Google Security Blog",
        title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example", date=datetime.now(timezone.utc), score=5,
        incident_officiel=True)
    monkeypatch.setattr(veille, "ALERT_MODE", False)

    groupes, _ = veille.group_articles(
        [([tiers], None), ([officiel], None)])

    conserves = [a for articles in groupes.values() for a in articles]
    assert len(conserves) == 1
    assert conserves[0] is tiers
    assert conserves[0].incident_officiel is True


def test_une_divulgation_officielle_survit_a_la_troncature_alert_max():
    hauts = []
    for rang in range(veille.ALERT_MAX):
        hauts.append(veille.Article(
            source="CERT-FR", title=f"Criticite {rang}",
            link=f"https://cert.example/{rang}",
            date=datetime.now(timezone.utc), score=18))
    officiel = veille.Article(
        source="Google Security Blog",
        title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example",
        date=datetime.now(timezone.utc), score=5, incident_officiel=True)
    groupes = {"CERT-FR": hauts, "Google Security Blog": [officiel]}

    majeurs = veille.choose_alerts(groupes, set())

    assert officiel in majeurs[:veille.ALERT_MAX]
    assert majeurs[0] is officiel


def test_le_plafond_d_alerte_par_defaut_est_dix():
    base = {cle: valeur for cle, valeur in os.environ.items()
            if cle not in {"ALERT_MAX", "ALERTE_MAX"}}
    racine = Path(veille.__file__).resolve().parent

    def lire(valeurs: dict[str, str]) -> str:
        resultat = subprocess.run(
            [sys.executable, "-c", "import veille; print(veille.ALERT_MAX)"],
            cwd=racine, env={**base, **valeurs}, capture_output=True, text=True,
            check=True)
        return resultat.stdout.strip()

    assert lire({}) == "10"
    assert lire({"ALERT_MAX": "7"}) == "7"
    assert lire({"ALERTE_MAX": "8"}) == "8"


def test_une_fusion_par_cve_ne_perd_pas_le_drapeau_officiel(monkeypatch):
    cible = veille.Article(
        source="Ransomware.live (victims)", title="Attaque sur un tiers",
        link="https://ransomware.example/cible", date=datetime.now(timezone.utc),
        score=8, cves=("CVE-2026-77777",))
    officiel = veille.Article(
        source="Google Security Blog",
        title="Unauthorized exfiltration from a testing environment",
        link="https://blog.google/example", date=datetime.now(timezone.utc), score=5,
        cves=("CVE-2026-77777",), incident_officiel=True)
    monkeypatch.setattr(veille, "ALERT_MODE", False)

    groupes, _ = veille.group_articles([([cible], None), ([officiel], None)])

    conserves = [a for articles in groupes.values() for a in articles]
    assert len(conserves) == 1
    assert conserves[0] is cible
    assert conserves[0].incident_officiel is True
