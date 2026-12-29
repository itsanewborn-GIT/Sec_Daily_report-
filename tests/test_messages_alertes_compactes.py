"""Messages d'alerte compacts : KEV/CVE + 4–5 mots-clés, lot groupé et un seul lien court."""
from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import quote

import requests

import veille


def _article(cve="CVE-2026-140457", source="GitHub Advisory", score=16):
    return veille.Article(
        source=source, title=f"{cve}: Missing Authentication for Critical Functionality "
        "Vulnerability in Hitachi Replication Manager.",
        link="https://example.test/avis", date=datetime(2026, 12, 22, tzinfo=timezone.utc),
        score=score, severity="high", cvss=9.8, cves=(cve,),
    )


def test_resume_alerte_courte_donne_le_cve_puis_quatre_ou_cinq_mots_cles():
    resume = veille.resume_alerte_courte(_article())

    assert resume == (
        "CVE-2026-140457: Missing, Authentication, Critical, Functionality, Hitachi"
    )
    assert len(resume.split(": ", 1)[1].split(", ")) == 5


def test_un_article_kev_est_marque_kev_et_complete_les_mots_cles():
    article = veille.Article(
        source="VulnCheck KEV", title="CVE-2026-76570: joomcode jc_tables",
        link="https://nvd.nist.gov/vuln/detail/CVE-2026-76570",
        date=datetime(2026, 12, 22, tzinfo=timezone.utc), score=17,
        severity="high", cvss=9.8, cves=("CVE-2026-76570",),
    )

    resume = veille.resume_alerte_courte(article)
    assert resume.startswith("KEV CVE-2026-76570: ")
    mots = resume.split(": ", 1)[1].split(", ")
    assert 4 <= len(mots) <= 5
    assert "jc_tables" in mots and "known exploited" in mots


def test_le_message_chat_groupe_trois_alertes_et_un_seul_lien_court(monkeypatch):
    premiers = [_article("CVE-2026-140457"), _article("CVE-2026-140452"),
                _article("CVE-2026-140456")]
    vus = []

    def court(url):
        vus.append(url)
        return "https://is.gd/abcd"

    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", court)
    texte = veille.message_alerte(premiers, reste=2)

    assert texte.splitlines()[0] == veille.ENTETE_ALERTES == "🚨 New #Cybersecurity alerts"
    assert sum(1 for ligne in texte.splitlines() if ligne.startswith("- CVE-")) == 3
    assert texte.count("https://") == 1 and "Details: https://is.gd/abcd" in texte
    assert "https://example.test/avis" not in texte
    assert "+2 more in the next alert" in texte
    assert len(vus) == 1
    assert vus[0].endswith("#alerte-CVE-2026-140457")


def test_le_message_chat_reprend_le_gabarit_x_de_la_capture(monkeypatch):
    def article(cve, titre, source, score):
        return veille.Article(
            source=source, title=titre, link=f"https://example.test/{cve}",
            date=datetime(2026, 12, 24, tzinfo=timezone.utc), score=score,
            severity="🔴", cvss=9.8, cves=(cve,),
        )

    articles = [
        article("CVE-2026-136823", "A vulnerability was found", "VulnCheck KEV", 19),
        article("CVE-2026-156441", "Quantum CatDV", "CISA KEV", 17),
        article("CVE-2024-47533", "cobblerd cobbler", "VulnCheck KEV", 16),
        article("CVE-2026-156442", "Quantum CatDV", "CISA KEV", 15),
    ]
    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", lambda url: "https://is.gd/aqoQ8h")

    assert veille.message_alerte(articles) == (
        "🚨 New #Cybersecurity alerts\n"
        "- KEV CVE-2026-136823: known exploited, VulnCheck KEV, score 19\n"
        "- KEV CVE-2026-156441: Quantum, CatDV, known exploited, CISA KEV\n"
        "- KEV CVE-2024-47533: cobblerd, cobbler, known exploited, VulnCheck KEV\n"
        "+1 more on the page\n"
        "Details: https://is.gd/aqoQ8h"
    )


def test_le_mail_d_alerte_partage_le_lien_court_et_son_ancre(monkeypatch):
    article = _article()
    vus = []

    def court(url):
        vus.append(url)
        return "https://is.gd/demo"

    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", court)
    _sujet, html, texte = veille.render_alert([article], 0)

    assert vus == [
        veille.PARTAGE_URL_PAGE.format(jour=veille.datetime.now(veille.TZ).date().isoformat())
        + "#alerte-CVE-2026-140457"
    ]
    assert "is.gd" in html
    assert "itsanewborn-git.github.io%2FSecDailyBrief%2Fsocial" not in html
    assert veille.PARTAGE_URL_PAGE.format(
        jour=veille.datetime.now(veille.TZ).date().isoformat()) + "#alerte-" not in html
    assert "is.gd" in texte


def test_le_raccourcisseur_garde_l_url_complete_si_le_service_echoue(monkeypatch):
    def panne(*args, **kwargs):
        raise requests.ConnectionError("indisponible")

    monkeypatch.setattr(veille, "_get_publique", panne)
    url = veille.PARTAGE_URL_PAGE.format(jour="2026-12-22") + "#alerte-CVE-2026-140457"

    assert veille.raccourcir_lien(url) == url
    assert veille._LIENS_COURTS == {url: url}


def test_le_raccourcisseur_lit_160_octets_avec_le_delai_restant_sur_le_get_public(monkeypatch):
    url = veille.PARTAGE_URL_PAGE.format(jour="2026-12-22") + "#alerte-CVE-2026-140457"
    vus = {}

    class Reponse:
        status_code = 200
        headers = {}

        def __init__(self):
            self.ferme = False

        def close(self):
            self.ferme = True

    reponse = Reponse()

    def get_public(session, cible, **options):
        vus["cible"] = cible
        vus["options"] = options
        return reponse

    def lecture(objet, plafond, delai):
        vus["lecture"] = (objet, plafond, delai)
        return b"https://is.gd/demo"

    monkeypatch.setattr(veille, "_get_publique", get_public)
    monkeypatch.setattr(veille, "lire_borne", lecture)

    assert veille.raccourcir_lien(url) == "https://is.gd/demo"
    assert vus["cible"] == "https://is.gd/create.php"
    assert vus["options"]["https_seulement"] is True
    assert vus["options"]["stream"] is True
    assert vus["options"]["params"]["url"] == url
    assert vus["lecture"][0] is reponse and vus["lecture"][1] == 160
    assert 0 < vus["lecture"][2] <= 5
    assert reponse.ferme is True


def test_ancre_alerte_est_stable_et_sure_pour_les_trois_sortes():
    assert veille.ancre_alerte("cve:CVE-2026-140457") == "alerte-CVE-2026-140457"
    assert veille.ancre_alerte("lien:WID-SEC-2026-5294") == "alerte-WID-SEC-2026-5294"
    assert veille.ancre_alerte("ai:2026-12-20-demo_agent") == "alerte-ai-2026-12-20-demo_agent"
    assert veille.ancre_alerte("lien:https://evil.test/<x>").startswith("alerte-lien-")
    assert "<" not in veille.ancre_alerte("lien:https://evil.test/<x>")


class _ReponseCourte:
    def __init__(self, status_code, corps):
        self.status_code = status_code
        self.headers = {"Content-Length": str(len(corps))}
        self._corps = corps
        self.ferme = False

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._corps

    def close(self):
        self.ferme = True


def test_le_raccourcisseur_bascule_sur_tinyurl_si_isgd_est_indisponible(monkeypatch):
    appels = []
    echec = _ReponseCourte(503, b"")
    succes = _ReponseCourte(200, b"https://tinyurl.com/demo123")

    def get_public(session, cible, **options):
        del session
        appels.append((cible, options))
        return echec if cible == "https://is.gd/create.php" else succes

    monkeypatch.setattr(veille, "_get_publique", get_public)
    url = "https://itsanewborn-git.github.io/SecDailyBrief/social/2026-12-24.html"

    assert veille.raccourcir_lien(url) == "https://tinyurl.com/demo123"
    assert [cible for cible, _ in appels] == [
        "https://is.gd/create.php", "https://tinyurl.com/api-create.php"]
    assert appels[0][1]["params"] == {"format": "simple", "url": url}
    assert appels[1][1]["params"] == {"url": url}
    assert appels[0][1]["timeout"] == appels[1][1]["timeout"] == 5.0
    assert appels[1][1]["https_seulement"] is True and appels[1][1]["stream"] is True
    assert echec.ferme is True and succes.ferme is True
    assert veille.raccourcir_lien(url) == "https://tinyurl.com/demo123"
    assert len(appels) == 2  # le cache processus évite un nouvel appel


def test_le_message_d_alerte_utilise_le_repli_court_et_non_l_url_complete(monkeypatch):
    echec = _ReponseCourte(503, b"")
    succes = _ReponseCourte(200, b"https://tinyurl.com/demo123")
    appels = []

    def get_public(session, cible, **options):
        del session, options
        appels.append(cible)
        return echec if cible == "https://is.gd/create.php" else succes

    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", veille.raccourcir_lien)
    monkeypatch.setattr(veille, "_get_publique", get_public)
    texte = veille.message_alerte([_article()])

    assert "Details: https://tinyurl.com/demo123" in texte
    assert "https://itsanewborn-git.github.io/SecDailyBrief/social" not in texte
    assert appels == ["https://is.gd/create.php", "https://tinyurl.com/api-create.php"]


def test_le_mail_quotidien_garde_le_meme_repli_si_les_deux_services_sont_en_panne(monkeypatch):
    appels = []

    def get_public(session, cible, **options):
        del session, options
        appels.append(cible)
        return _ReponseCourte(503, b"")

    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", veille.raccourcir_lien)
    monkeypatch.setattr(veille, "_get_publique", get_public)
    article = _article()
    groupes = {article.source: [article]}
    long = veille.PARTAGE_URL_PAGE.format(
        jour=veille.datetime.now(veille.TZ).date().isoformat())

    html = veille.render_html(groupes, [], max_articles=100)
    texte = veille.render_text(groupes, [], max_articles=100)

    assert appels == ["https://is.gd/create.php", "https://tinyurl.com/api-create.php"]
    assert veille._LIENS_COURTS == {long: long}
    for rendu in (html, texte):
        assert quote(long, safe="") in rendu and "is.gd%2F" not in rendu
        assert "tinyurl.com" not in rendu


def test_un_lien_plus_long_que_l_original_n_est_jamais_accepte(monkeypatch):
    appels = []

    def get_public(session, cible, **options):
        del session, options
        appels.append(cible)
        return (_ReponseCourte(200, b"https://is.gd/abcd") if cible == "https://is.gd/create.php"
                else _ReponseCourte(200, b"https://tinyurl.com/abc123"))

    monkeypatch.setattr(veille, "_get_publique", get_public)
    url = "https://a.test"

    assert veille.raccourcir_lien(url) == url
    assert len(appels) == 2
    assert veille._LIENS_COURTS == {url: url}
