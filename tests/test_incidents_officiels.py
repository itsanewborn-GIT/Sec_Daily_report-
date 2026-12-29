"""Divulgations officielles d'incident : sources, filtre et exclusion du seuil."""
from __future__ import annotations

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
                    "Apple Security Research", "OpenAI News",
                    "SEC EDGAR 8-K (Item 1.05)"):
        assert attendu in noms
        assert attendu in veille.OFFICIAL_INCIDENT_SOURCES
    assert any(source["name"] == "OpenAI News"
               and source["url"] == "https://openai.com/news/rss.xml"
               for source in veille.RSS_SOURCES)
    assert any(source["name"] == "SEC EDGAR 8-K (Item 1.05)"
               and "action=getcurrent" in source["url"]
               and "item 1.05" in source["require_any_texte"]
               and "material cybersecurity incident" in source["require_any_texte"]
               for source in veille.RSS_SOURCES)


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


def test_le_flux_edgar_ne_garde_que_les_8k_item_105(monkeypatch):
    maintenant = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    xml = (
        "<?xml version='1.0' encoding='utf-8'?>"
        "<feed xmlns='http://www.w3.org/2005/Atom'><title>SEC EDGAR 8-K</title>"
        "<entry><title>8-K - Example Corp (0000000001) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/1/000000000126000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Item 1.05: Material Cybersecurity Incidents</summary>"
        "</entry>"
        "<entry><title>8-K - Other Corp (0000000002) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/2/000000000226000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Item 2.02: Results of Operations</summary>"
        "</entry>"
        "<entry><title>8-K - Third Corp (0000000003) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/3/000000000326000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Item 2.02: Results of Operations, EPS $1.05 per share</summary>"
        "</entry>"
        "<entry><title>8-K - Fourth Corp (0000000004) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/4/000000000426000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Item  1.05: Material Cybersecurity Incidents</summary>"
        "</entry>"
        "<entry><title>8-K - Fifth Corp (0000000005) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/5/000000000526000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Item 2.02: No material cybersecurity incident</summary>"
        "</entry>"
        "<entry><title>8-K - Sixth Corp (0000000006) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/6/000000000626000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Material  Cybersecurity  Incident reported</summary>"
        "</entry>"
        "<entry><title>8-K - Seventh Corp (0000000007) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/7/000000000726000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Item 1.05: No material cybersecurity incident</summary>"
        "</entry>"
        "<entry><title>8-K - Eighth Corp (0000000008) (Filer)</title>"
        "<link rel='alternate' type='text/html' "
        "href='https://www.sec.gov/Archives/edgar/data/8/000000000826000001/index.htm'/>"
        f"<updated>{maintenant}</updated>"
        "<summary>Filed: 2026-12-29 Item 2.02: No material cybersecurity incident was "
        "identified. A material cybersecurity incident later occurred</summary>"
        "</entry></feed>"
    ).encode("utf-8")
    monkeypatch.setattr(veille, "ALERT_MODE", True)
    monkeypatch.setattr(veille, "fetch_feed", lambda *a, **k: veille.CorpsLu(
        "https://www.sec.gov/cgi-bin/browse-edgar?action=getcurrent&type=8-K&output=atom",
        xml))
    source = next(s for s in veille.RSS_SOURCES
                  if s["name"] == "SEC EDGAR 8-K (Item 1.05)")

    articles, erreur = veille.collect_rss(
        object(), source, datetime.now(timezone.utc) - timedelta(days=1), set())

    assert erreur is None
    titres = {a.title.split(" (")[0] for a in articles}
    assert titres == {"8-K - Example Corp", "8-K - Fourth Corp", "8-K - Sixth Corp",
                      "8-K - Eighth Corp"}
    assert all(a.incident_officiel for a in articles)
    assert all("2.02" not in a.detail for a in articles)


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
