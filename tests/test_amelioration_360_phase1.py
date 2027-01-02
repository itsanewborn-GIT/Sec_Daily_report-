"""Quick wins du plan d'amélioration à 360° : preuves rouges puis vertes."""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest
import requests

import veille


def _article(source="X", *, link="https://example.test/1", score=0, cves=(), title="t"):
    return veille.Article(
        source=source,
        title=title,
        link=link,
        date=datetime.now(timezone.utc),
        score=score,
        cves=cves,
    )


def _ssvc_document(exploitation="active", automatable="no", impact="partial"):
    return {"containers": {"adp": [{
        "title": "CISA ADP Vulnrichment",
        "metrics": [{"other": {"type": "ssvc", "content": {"options": [
            {"Exploitation": exploitation},
            {"Automatable": automatable},
            {"Technical Impact": impact},
        ]}}}],
    }]}}


class _Reponse:
    def __init__(self, charge=None, code=200, *, brut=None):
        self._brut = (brut if brut is not None
                      else json.dumps(charge if charge is not None else {}).encode("utf-8"))
        self.status_code = code
        self.headers = {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._brut

    def close(self):
        return None


class _SessionListe:
    def __init__(self, *reponses):
        self.reponses = list(reponses)
        self.urls = []

    def get(self, url, **options):
        del options
        self.urls.append(url)
        return self.reponses.pop(0)


# --- Images distantes -------------------------------------------------------


def test_le_mail_html_ne_charge_que_les_logos_de_partage_distants():
    article = _article(title="Alerte", score=20, cves=("CVE-2026-50001",))
    html = veille.render_html({"X": [article]}, [], max_articles=100, partage={
        "date": "2026-12-21",
        "textes": {"x": {"texte": "x"}, "bluesky": {"texte": "b"}},
    })

    assert "Partager sur" in html
    sources = re.findall(r'<img\b[^>]*\bsrc="([^"]+)"', html, re.IGNORECASE)
    assert sources == [
        f"{veille.PARTAGE_LOGO_BASE}{cle}.png"
        for cle in ("x", "bluesky", "telegram")
    ]
    assert "discord.png" not in html
    assert 'title="Partager sur Discord"' in html and ">Discord</a>" in html
    assert 'href="https://x.com/intent/tweet?text=' in html
    assert 'href="https://bsky.app/intent/compose?text=' in html
    assert 'href="https://t.me/share/url?url=' in html
    assert f'href="{veille.PARTAGE_URL_DISCORD}"' in html


# --- VulnCheck : l'empreinte est une condition, pas une option ---------------


def _archive_vulncheck():
    import io
    import zipfile

    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w") as paquet:
        paquet.writestr(veille.VULNCHECK_FICHIER, json.dumps([]))
    return tampon.getvalue()


class _SessionVulnCheck:
    def __init__(self, entree, archive):
        self.entree = entree
        self.archive = archive
        self.appels = []

    def get(self, url, **options):
        self.appels.append((url, options))
        if url == veille.VULNCHECK_URL:
            return _Reponse({"data": [self.entree]})
        return _Reponse(brut=self.archive)


@pytest.mark.parametrize("empreinte", [
    None,
    "",
    "a" * 63,
    "g" * 64,
    {"valeur": "a" * 64},
])
def test_vulncheck_exige_une_sha256_valide_avant_de_telecharger(
        monkeypatch, empreinte):
    import hashlib

    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    archive = _archive_vulncheck()
    entree = {"url": "https://stockage.example/kev.zip"}
    if empreinte is not None:
        entree["sha256"] = empreinte
    session = _SessionVulnCheck(entree, archive)

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert articles == []
    assert erreur and veille.SOURCE_VULNCHECK in erreur
    assert len(session.appels) == 1, "l'archive non vérifiable ne doit pas être téléchargée"
    assert hashlib.sha256(archive).hexdigest() not in str(erreur)


def test_vulncheck_accepte_la_sha256_reelle_de_64_hexadecimaux(monkeypatch):
    import hashlib

    monkeypatch.setenv("VULNCHECK_API_KEY", "jeton-de-test")
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    archive = _archive_vulncheck()
    session = _SessionVulnCheck({
        "url": "https://stockage.example/kev.zip",
        "sha256": hashlib.sha256(archive).hexdigest(),
    }, archive)

    articles, erreur = veille.collect_vulncheck_kev(
        session, datetime.now(timezone.utc) - timedelta(days=2))

    assert articles == [] and erreur is None
    assert len(session.appels) == 2


# --- Parité alerte / rapport et cache SSVC ---------------------------------


def _sortie_alerte(monkeypatch, tmp_path, resultats, session=None):
    """Exécute le chemin d'alerte avec le réseau, l'état et les canaux neutralisés."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(veille, "validate_config", lambda *a, **k: {})
    monkeypatch.setattr(veille, "load_alert_state", lambda: ([], True))
    monkeypatch.setattr(veille, "create_session", lambda: session or object())
    monkeypatch.setattr(veille, "demarrer_budget", lambda *a, **k: None)
    monkeypatch.setattr(veille, "_budget_epuise", lambda: False)
    monkeypatch.setattr(veille, "sources_alerte", lambda: [])
    monkeypatch.setattr(veille, "fetch_mirage_stats", lambda s: {})
    monkeypatch.setattr(veille, "enrich_with_mirage", lambda *a: None)
    monkeypatch.setattr(veille, "fetch_circl_sightings", lambda s: {})
    monkeypatch.setattr(veille, "enrich_with_circl", lambda *a: None)
    monkeypatch.setattr(veille, "open_db", lambda: None)
    monkeypatch.setattr(veille, "record_source_results", lambda *a: None)
    monkeypatch.setattr(veille, "load_cvss_cache", lambda conn: {})
    monkeypatch.setattr(veille, "load_products", lambda conn: {})
    monkeypatch.setattr(veille, "enrich", lambda *a, **k: {})
    monkeypatch.setattr(veille, "collecter_apis", lambda *a: resultats)
    monkeypatch.setattr(veille, "dedupe_ransomware", lambda r: r)
    monkeypatch.setattr(veille, "collecter_orca_alertes", lambda s: ([], None, None))
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [])
    monkeypatch.setattr(veille, "ALERT_MAIL", True)
    monkeypatch.setattr(veille, "poster_alertes", lambda texte, **options: 0)
    envois = []
    monkeypatch.setattr(
        veille, "send_email",
        lambda *a, **k: envois.append(a[1:4]),
    )
    veille._main_alert_sous_verrou()
    return envois


def test_une_alerte_sous_le_seuil_le_franchit_par_trois_sources_fortes(
        monkeypatch, tmp_path):
    cve = "CVE-2026-60001"
    principal = _article(
        source=veille.SOURCE_GITHUB, link="https://example.test/alerte-corroboration",
        score=veille.ALERT_THRESHOLD - 3, cves=(cve,), title="Trois sources fortes",
    )
    autres = [
        _article(source=veille.SOURCE_KEV, link="https://example.test/kev",
                 cves=(cve,), title="KEV"),
        _article(source=veille.SOURCE_NVD, link="https://example.test/nvd",
                 cves=(cve,), title="NVD"),
    ]
    monkeypatch.setattr(veille, "enrichir_ssvc", lambda *a, **k: 0)

    envois = _sortie_alerte(monkeypatch, tmp_path, [([principal, *autres], None)])

    assert principal.score == veille.ALERT_THRESHOLD
    assert principal.corroborated_forts == 3
    assert len(envois) == 1, "l'alerte doit utiliser la même corroboration que le rapport"


def test_une_alerte_sous_le_seuil_le_franchit_par_une_decision_ssvc_complete(
        monkeypatch, tmp_path):
    cve = "CVE-2026-60002"
    article = _article(
        source=veille.SOURCE_GITHUB, link="https://example.test/alerte-ssvc",
        score=veille.ALERT_THRESHOLD - 7, cves=(cve,), title="SSVC complète",
    )
    session = _SessionListe(_Reponse(
        _ssvc_document("active", "yes", "total"), 200))

    envois = _sortie_alerte(monkeypatch, tmp_path, [([article], None)], session)

    assert article.score == veille.ALERT_THRESHOLD
    assert "SSVC:active" in article.tags and "SSVC:automatable" in article.tags
    assert len(session.urls) == 1
    assert len(envois) == 1, "l'alerte doit appliquer le SSVC avant de choisir"


@pytest.mark.parametrize("code,charge", [
    (404, None),
    (200, _ssvc_document("active", "yes", "total")),
])
def test_ssvc_cache_a_une_duree_de_vie_et_se_reverifie_apres(
        monkeypatch, tmp_path, code, charge):
    monkeypatch.chdir(tmp_path)
    cve = "CVE-2026-60003"
    maintenant = datetime(2026, 12, 21, 12, tzinfo=timezone.utc)
    premiere = _SessionListe(_Reponse(charge, code))
    premier = _article(cves=(cve,), score=3, link="https://example.test/ssvc-1")
    veille.enrichir_ssvc(premiere, {"ALERTS": [premier]}, maintenant=maintenant)

    assert len(premiere.urls) == 1
    donnees = json.loads((tmp_path / veille.SSVC_CACHE_FILE).read_text(encoding="utf-8"))
    entree = donnees["cves"][cve]
    assert entree["http_status"] == code
    assert {"decision", "observed_at", "expires_at"} <= set(entree)
    if code == 404:
        assert entree["decision"] == {}
    else:
        assert entree["decision"] == {
            "Exploitation": "active", "Automatable": "yes", "Technical Impact": "total"}

    frais = _SessionListe(_Reponse(charge, code))
    deuxieme = _article(cves=(cve,), score=3, link="https://example.test/ssvc-2")
    veille.enrichir_ssvc(
        frais, {"ALERTS": [deuxieme]}, maintenant=maintenant + timedelta(days=6))
    assert frais.urls == [], "un cache encore frais ne doit pas être redemandé"

    expire = _SessionListe(_Reponse(charge, code))
    troisieme = _article(cves=(cve,), score=3, link="https://example.test/ssvc-3")
    veille.enrichir_ssvc(
        expire, {"ALERTS": [troisieme]}, maintenant=maintenant + timedelta(days=8))
    assert len(expire.urls) == 1, "un cache expiré, même un 404 vide, est revérifié"


def test_ssvc_choisit_la_decision_la_plus_grave_d_un_article_multi_cve(
        monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    article = _article(
        cves=("CVE-2026-60004", "CVE-2026-60005", "CVE-2026-60006"),
        score=3, link="https://example.test/ssvc-multi",
    )
    session = _SessionListe(
        _Reponse(_ssvc_document("poc", "yes", "total")),
        _Reponse(_ssvc_document("active", "no", "partial")),
        _Reponse(_ssvc_document("active", "yes", "total")),
    )

    veille.enrichir_ssvc(
        session, {"ALERTS": [article]},
        maintenant=datetime(2026, 12, 21, 12, tzinfo=timezone.utc),
    )

    assert article.score == 10
    assert "SSVC:active" in article.tags and "SSVC:automatable" in article.tags


def test_un_ancien_cache_ssvc_sans_date_est_reverifie(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    cve = "CVE-2026-60007"
    (tmp_path / veille.SSVC_CACHE_FILE).write_text(
        json.dumps({cve: {"Exploitation": "active", "Automatable": "no",
                          "Technical Impact": "partial"}}),
        encoding="utf-8",
    )
    session = _SessionListe(_Reponse(_ssvc_document("active", "yes", "total")))
    article = _article(cves=(cve,), score=3, link="https://example.test/ssvc-ancien")

    veille.enrichir_ssvc(
        session, {"ALERTS": [article]},
        maintenant=datetime(2026, 12, 21, 12, tzinfo=timezone.utc),
    )

    assert len(session.urls) == 1
    assert article.score == 10


def test_une_reponse_200_sans_ssvc_remplace_une_ancienne_decision_expiree(
        monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    cve = "CVE-2026-60009"
    maintenant = datetime(2026, 12, 21, 12, tzinfo=timezone.utc)
    premier = _SessionListe(_Reponse(_ssvc_document("active", "yes", "total")))
    initial = _article(cves=(cve,), score=3, link="https://example.test/ssvc-encore")
    veille.enrichir_ssvc(premier, {"ALERTS": [initial]}, maintenant=maintenant)
    assert initial.score == 10
    sans_decision = {"containers": {"adp": []}}
    second = _SessionListe(_Reponse(sans_decision, 200))
    article = _article(cves=(cve,), score=3, link="https://example.test/ssvc-apres")

    veille.enrichir_ssvc(
        second, {"ALERTS": [article]}, maintenant=maintenant + timedelta(days=8))

    assert len(second.urls) == 1
    assert article.score == 3
    assert "SSVC:active" not in article.tags
    donnees = json.loads((tmp_path / veille.SSVC_CACHE_FILE).read_text(encoding="utf-8"))
    entree = donnees["cves"][cve]
    assert entree["http_status"] == 200 and entree["decision"] == {}


# --- Sources tentées et âge du cache KEV ------------------------------------


def test_les_collecteurs_sans_cle_ne_sont_pas_comptes_comme_tentes(monkeypatch):
    monkeypatch.delenv("VULNCHECK_API_KEY", raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "")
    monkeypatch.setattr(veille, "VULDB_RSS_ENABLED", False)
    monkeypatch.setattr(veille, "SOURCES_TENTEES", set())
    appels = []

    def collecteur(nom):
        def appeler(session, since, seen):
            del session, since, seen
            appels.append(nom)
            return [], None
        return appeler

    monkeypatch.setattr(veille, "COLLECTEURS", (
        (veille.SOURCE_KEV, collecteur(veille.SOURCE_KEV)),
        (veille.SOURCE_VULNCHECK, collecteur(veille.SOURCE_VULNCHECK)),
        (veille.SOURCE_RANSOMWARE_TAXII, collecteur(veille.SOURCE_RANSOMWARE_TAXII)),
    ))

    veille.collecter_apis(object(), datetime.now(timezone.utc), set())

    assert appels == [veille.SOURCE_KEV]
    assert veille.SOURCES_TENTEES == {veille.SOURCE_KEV}


def test_le_rapport_utilise_les_sources_tentees_comme_denominateur():
    article = _article(score=20, title="Source tentée")
    totaux = veille.compute_totals({"X": [article]}, total_sources=2)
    html = veille.render_html(
        {"X": [article]}, [], sources_attempted=2, max_articles=100)
    texte = veille.render_text(
        {"X": [article]}, [], sources_attempted=2, max_articles=100)

    assert totaux["total_sources"] == 2
    assert "1/2 sources active" in html
    assert "1/2 sources active" in texte


def test_le_denominateur_par_defaut_est_celui_des_sources_tentees(monkeypatch):
    monkeypatch.delenv("VULNCHECK_API_KEY", raising=False)
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "")

    total = veille._sources_tentees_prevues()

    assert total == 206
    assert veille.compute_totals({})["total_sources"] == 206
    assert veille.degradation_reason(["boom"] * total) == "No reachable source"


def test_la_marge_de_preselection_prend_le_plus_fort_bonus_de_corroboration(monkeypatch):
    monkeypatch.setattr(veille, "CORROBORATION_BONUS", 0)
    monkeypatch.setattr(veille, "CORROBORATION_BONUS_DEUX", 20)
    article = _article(cves=("CVE-2026-60010",), score=0,
                       link="https://example.test/preselection")

    retenus = veille.preselect({article.source: [article]}, set())

    assert retenus == {article.source: [article]}


def test_le_cache_kev_utilise_est_visible_avec_son_age(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(veille, "CACHE_FALLBACKS", {})
    monkeypatch.setattr(veille, "KEV_VULNS", [])
    maintenant = datetime.now(timezone.utc)
    cache = {
        "fetched_at": (maintenant - timedelta(hours=2)).isoformat(),
        "vulnerabilities": [{
            "cveID": "CVE-2026-60008",
            "vendorProject": "Exemple",
            "product": "Produit",
            "shortDescription": "Exploitation observée.",
            "dateAdded": maintenant.date().isoformat(),
            "knownRansomwareCampaignUse": "Unknown",
        }],
    }
    (tmp_path / veille.KEV_CACHE_FILE).write_text(json.dumps(cache), encoding="utf-8")

    class SessionEnPanne:
        def get(self, *args, **kwargs):
            raise requests.ConnectionError("CISA indisponible")

    articles, erreur = veille.collect_cisa_kev(SessionEnPanne(), set())

    assert len(articles) == 1 and erreur is None
    notes = veille._notes_cache()
    assert len(notes) == 1
    assert "CISA KEV" in notes[0] and "age 2 h" in notes[0]
    html = veille.render_html({}, [], cache_notices=notes, max_articles=100)
    texte = veille.render_text({}, [], cache_notices=notes, max_articles=100)
    assert notes[0] in html and notes[0] in texte
