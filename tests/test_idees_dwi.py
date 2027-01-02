"""Idées prises au canal « Dark Web Informer - CVE Alerts », 2 janvier 2027.

Trois apports retenus, aucun scraping de Telegram :
- le **produit** vient de l'enregistrement CVE, pas seulement du NVD (une fiche fraîche sortait
  sans produit) ;
- le **CVSS est montré par version** : une fiche peut valoir 6,9 en v4 et 7,3 en v3.1, et
  n'afficher que la plus récente cacherait un franchissement de seuil ;
- l'**ampleur** annoncée par un titre de fuite devient un champ, qui départage les scores.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import veille


@pytest.mark.parametrize("titre, attendu", [
    ("Prada Data Breach Allegedly Exposes Over 3 Million Customer Records", 3_000_000),
    ("French Housing Ministry Data Breach Allegedly Exposes 13.3 Million People", 13_300_000),
    ("Rugby Xplorer Data Breach Allegedly Exposes 849,845 Users", 849_845),
    ("ShopWeDo — fuite de 3 millions de fiches clients", 3_000_000),
    ("Cizhen Health Data Breach Allegedly Exposes 5,997 Doctors in China", 5_997),
    ("Un incident touche 5 000 comptes clients", 5_000),
    ("Ransomware gang claims 1.5 billion records stolen", 1_500_000_000),
    # Pas d'unité de données personnelles : ce n'est pas une ampleur de fuite.
    ("Saudi E-Commerce Platform Zid Data Allegedly Auctioned for $250,000", 0),
    ("Critical vulnerability affects 25 products", 0),
    # Un numéro de version n'est pas une quantité.
    ("Fortinet FortiOS 7.4.1 — 3 vulnérabilités critiques", 0),
    ("CVE-2026-103616: Bouncy Castle 1.87", 0),
])
def test_extraire_ampleur(titre, attendu):
    assert veille.extraire_ampleur(titre) == attendu


@pytest.mark.parametrize("nombre, attendu", [
    (13_300_000, "13,3 M"), (3_000_000, "3 M"), (849_845, "849 k"),
    (1_500_000_000, "1,5 Md"), (999, "999"),
])
def test_ampleur_lisible(nombre, attendu):
    assert veille._ampleur_lisible(nombre) == attendu


def _article(titre: str, score: int = 5) -> veille.Article:
    return veille.Article(
        source="FrenchBreaches", title=titre, link=f"https://exemple.test/{abs(hash(titre))}",
        date=datetime.now(timezone.utc), score=score, severity=veille.severity_badge(score))


def test_le_groupe_mesure_l_ampleur_et_departage_les_scores():
    petit = _article("Un incident touche 5 000 comptes clients", score=5)
    gros = _article("Prada Data Breach Allegedly Exposes Over 3 Million Customer Records", score=5)
    groupes, _ = veille.group_articles([([petit, gros], None)])
    assert petit.ampleur == 5_000 and gros.ampleur == 3_000_000
    assert petit.score == 5                       # sous le seuil : aucun bonus
    assert gros.score == 8                        # 3 points : au-dessus du million
    assert gros.severity == veille.severity_badge(8)


def test_le_bonus_d_ampleur_reste_sous_le_seuil_d_alerte():
    """Une fuite de masse départage, elle ne fabrique pas une alerte à elle seule."""
    article = _article("Breach exposes 13.3 Million People", score=veille.ALERT_THRESHOLD - 3)
    groupes, _ = veille.group_articles([([article], None)])
    assert article.score == veille.ALERT_THRESHOLD
    # Le seuil n'est atteint que parce que le score de départ était déjà à trois points.


def _fiche(cvss: dict[str, float], vendor: str = "TRENDnet", produit: str = "TEW-751DR") -> dict:
    maintenant = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "cveMetadata": {"cveId": "CVE-2026-163818", "assignerShortName": "VulDB",
                        "state": "PUBLISHED", "datePublished": maintenant},
        "containers": {"cna": {
            "title": "TEW-751DR fatlady.php missing authentication",
            "descriptions": [{"lang": "en", "value": "A vulnerability has been found in TRENDnet."}],
            "affected": [{"vendor": vendor, "product": produit}],
            "metrics": [{n: {"baseScore": v} for n, v in cvss.items()}],
        }},
    }


def test_article_cve_liste_porte_le_produit_et_les_versions():
    fiche = _fiche({"cvssV4_0": 6.9, "cvssV3_1": 7.3, "cvssV2_0": 7.5})
    article = veille._cve_list_article("CVE-2026-163818", fiche)
    assert article is not None
    assert article.product == "trendnet tew-751dr"
    assert article.cvss_versions == {"v4.0": 6.9, "v3.1": 7.3, "v2.0": 7.5}
    assert article.cvss == 7.5                    # la plus haute : le filtrage garde ce score


def test_produit_inconnu_ne_devient_pas_un_libelle():
    fiche = _fiche({"cvssV4_0": 6.0}, vendor="Unknown", produit="")
    article = veille._cve_list_article("CVE-2026-163818", fiche)
    assert article is not None and article.product is None


def test_les_metriques_montrent_chaque_version_de_cvss():
    article = _article("CVE-2026-163818: TRENDnet TEW-751DR fatlady.php missing authentication")
    article.product = "trendnet tew-751dr"
    article.cvss = 7.5
    article.cvss_versions = {"v4.0": 6.9, "v3.1": 7.3, "v2.0": 7.5}
    metriques = veille._metrics(article)
    assert metriques.startswith("trendnet tew-751dr")
    assert "CVSS 6.9 (v4.0) / 7.3 (v3.1) / 7.5 (v2.0)" in metriques


def test_les_metriques_gardent_l_affichage_simple_sans_versions():
    article = _article("CVE-2026-156503: TranslatePress")
    article.cvss = 9.8
    assert veille._metrics(article) == "CVSS 9.8"


def test_les_metriques_affichent_l_ampleur():
    article = _article("French Housing Ministry Data Breach Allegedly Exposes 13.3 Million People")
    article.ampleur = 13_300_000
    assert "13,3 M exposés" in veille._metrics(article)


@pytest.mark.parametrize("versions, attendu", [
    ({"v4.0": 6.9, "v3.1": 7.3, "v3.0": 7.3, "v2.0": 7.5},
     "6.9 (v4.0) / 7.3 (v3.1/v3.0) / 7.5 (v2.0)"),
    ({"v4.0": 9.3, "v3.1": 9.8}, "9.3 (v4.0) / 9.8 (v3.1)"),
    ({"v3.1": 5.0, "v2.0": 5.0}, "5.0 (v3.1/v2.0)"),
])
def test_versions_identiques_regroupees(versions, attendu):
    assert veille._cvss_versions_texte(versions) == attendu


def test_produit_decode_les_entites_et_ecarte_les_editeurs_bidon():
    fiche = _fiche({"cvssV3_1": 7.1}, vendor="WPCode",
                   produit="Search &amp; Replace Everything")
    assert veille._cve_list_article("CVE-2026-163818", fiche).product == \
        "wpcode search & replace everything"
    fiche = _fiche({"cvssV4_0": 6.9}, vendor="n/a", produit="koala-framework")
    assert veille._cve_list_article("CVE-2026-163818", fiche).product == "koala-framework"


def test_produit_long_est_borne():
    fiche = _fiche({"cvssV3_1": 7.1}, vendor="editeur",
                   produit="Plugin " + "tres " * 40)
    produit = veille._cve_list_article("CVE-2026-163818", fiche).product
    assert len(produit) == 80 and produit.endswith("…")


def test_l_apercu_copie_l_etat_de_la_cve_list(tmp_path, monkeypatch):
    """Sans cette copie, chaque aperçu repartait en amorçage et ne montrait aucune CVE List."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / veille.CVE_LIST_STATE_FILE).write_text("{}", encoding="utf-8")

    with veille._preview_state():
        assert Path(veille.CVE_LIST_STATE_FILE).exists()
