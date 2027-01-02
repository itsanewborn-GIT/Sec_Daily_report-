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


def _article(titre: str, score: int = 5, source: str = "FrenchBreaches") -> veille.Article:
    return veille.Article(
        source=source, title=titre, link=f"https://exemple.test/{abs(hash((source, titre)))}",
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


# --- Registre de vérification des fuites (Have I Been Pwned) --------------------------------

def _fuite(nom, comptes, date="2026-12-30", domaine=None, verifie=True):
    return {"Name": nom, "PwnCount": comptes, "BreachDate": date,
            "Domain": domaine, "IsVerified": verifie}


def test_les_cles_supportent_un_nom_ecrit_en_plusieurs_morceaux():
    """« Stanley Black & Decker » doit rencontrer la clé `stanleyblackanddecker` du registre."""
    cles = veille._hibp_cles("Stanley Black & Decker data breach")
    assert cles["stanleyblackanddecker"] is True
    assert cles["databreach"] is False                         # minuscules : pas un nom propre
    assert "zid" not in veille._hibp_cles("Zid")               # 3 lettres : sous le seuil


def test_un_sigle_court_n_entre_pas_au_registre():
    """« MR » (57 678 comptes) se confondrait avec n'importe quel sigle du rapport."""
    assert veille._hibp_cles("MR") == {}
    assert veille._hibp_cle_entree({"Name": "MR"}) == ""
    assert veille._hibp_cle_entree({"Name": "", "Domain": "mr.be"}) == ""


def test_le_registre_ecarte_spam_fabrique_et_retire(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    fuites = [_fuite("Vail", 8_945_406, domaine="vail.com"),
              {**_fuite("Faux", 1_000), "IsFabricated": True},
              {**_fuite("Spam", 1_000), "IsSpamList": True},
              {**_fuite("Vieux", 1_000), "IsRetired": True}]

    class Reponse:
        def close(self):
            pass

    class Session:
        def get(self, *a, **k):
            return Reponse()

    monkeypatch.setattr(veille, "_verifier", lambda r: None)
    monkeypatch.setattr(veille, "_json_borne", lambda r: fuites)

    index = veille.index_hibp(Session())

    assert set(index) == {"vail"}
    assert index["vail"]["comptes"] == 8_945_406
    assert (tmp_path / veille.HIBP_CACHE_FILE).exists()


def test_un_registre_illisible_n_empeche_rien(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / veille.HIBP_CACHE_FILE).write_text("{pas du json", encoding="utf-8")

    class Session:
        def get(self, *a, **k):
            raise veille.requests.ConnectionError("down")

    assert veille.index_hibp(Session()) == {}
    assert veille.verifier_fuites_hibp(Session(), {}) == 0


def test_une_fuite_avere_est_annotee_et_une_revendication_ne_l_est_pas(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    reelle = _article("Stanley Black & Decker breach exposes 4.5 Million records", score=6)
    annonce = _article("Prada Data Breach Allegedly Exposes Over 3 Million Customer Records", score=6)
    index = {"stanleyblackanddecker": {"nom": "StanleyBlackAndDecker", "comptes": 4_571_203,
                                      "date": "2026-12-17", "verifie": True}}
    monkeypatch.setattr(veille, "index_hibp", lambda session: index)

    marques = veille.verifier_fuites_hibp(object(), {"Alertes": [reelle, annonce]})

    assert marques == 1
    assert reelle.fuite_verifiee["comptes"] == 4_571_203
    assert reelle.score == 8                       # +2 : vérifié, sans classer seul
    assert annonce.fuite_verifiee == {}            # revendication : rien d'écrit
    assert "✔ HIBP 4,6 M comptes" in veille._metrics(reelle)
    assert "HIBP" not in veille._metrics(annonce)


def test_l_hote_du_lien_ne_designe_pas_la_victime(tmp_path, monkeypatch):
    """Mesure du 2 janvier : l'hôte annonçait « Substack » et « Malwarebytes » pour leurs blogs."""
    monkeypatch.chdir(tmp_path)
    article = _article("A hacker's treasure map to modern power grids")
    article.link = "https://quelquun.substack.com/p/hacker-treasure-map"
    index = {"substack": {"nom": "Substack", "comptes": 663_121, "date": "2025-10-23",
                          "verifie": True}}
    monkeypatch.setattr(veille, "index_hibp", lambda session: index)

    veille.verifier_fuites_hibp(object(), {"it4sec": [article]})

    assert article.fuite_verifiee == {}


def test_un_mot_courant_en_minuscules_ne_verifie_rien(tmp_path, monkeypatch):
    """`start_tls()` désignait la fuite « Start » de 7 455 386 comptes."""
    monkeypatch.chdir(tmp_path)
    article = _article("CPython [CVE-2026-159501] asyncio.StreamWriter.start_tls() reachable")
    index = {"start": {"nom": "Start", "comptes": 7_455_386, "date": "2021-06-01",
                       "verifie": True}}
    monkeypatch.setattr(veille, "index_hibp", lambda session: index)

    veille.verifier_fuites_hibp(object(), {"oss-security": [article]})

    assert article.fuite_verifiee == {}


def test_l_article_de_have_i_been_pwned_n_est_pas_re_annote(tmp_path, monkeypatch):
    """Sa propre ligne porte déjà le compte exact : l'annoter une seconde fois la doublerait."""
    monkeypatch.chdir(tmp_path)
    article = _article("Vail — 8 945 406 accounts exposed", score=9)
    article.source = veille.SOURCE_HIBP
    monkeypatch.setattr(veille, "index_hibp",
                        lambda session: {"vail": {"nom": "Vail", "comptes": 8_945_406,
                                                  "date": "2026-12-01", "verifie": True}})

    assert veille.verifier_fuites_hibp(object(), {"Darkweb": [article]}) == 0
    assert article.score == 9 and article.fuite_verifiee == {}


# --- Dossiers d'incident : plusieurs rédactions, un seul événement -------------------------

def _titres(*couples):
    groupes = {}
    for src, titre in couples:
        groupes.setdefault(src, []).append(_article(titre, score=6, source=src))
    return groupes


def test_cinq_redactions_ne_font_plus_cinq_lignes():
    """Mesure du 2 janvier 2027 : le kit « d0wnp0ur » sortait cinq fois, scores 1 à 6."""
    groupes = _titres(
        ("BleepingComputer", 'New iOS exploit kit "d0wnp0ur" targets iPhones to steal cookies'),
        ("Dark Web Informer", "Hackers Test d0wnp0ur iPhone Exploit Kit on Hacked Websites"),
        ("IT-Connect", "d0wnp0ur : ce kit de piratage cible les iPhone sous iOS 27"),
        ("Security Affairs", "One in Three iPhones Exposed as d0wnp0ur Exploit Kit Goes Live"),
        ("The Hacker News", "New d0wnp0ur Exploit Kit Targets iOS 27 Users"),
    )

    repliés = veille.regrouper_dossiers(groupes)

    restants = [a for arts in groupes.values() for a in arts]
    assert repliés == 4 and len(restants) == 1
    gardien = restants[0]
    assert gardien.voix_independantes == 5
    assert len(gardien.also_covered) == 4
    assert "5 rédactions" in veille._metrics(gardien)
    assert gardien.score == 6 + veille.DOSSIER_BONUS_TROIS


def test_les_agregateurs_de_fuites_ne_font_qu_une_voix():
    """Ransomware.live, Ransomfeed et ThreatCluster republient la même revendication."""
    groupes = _titres(
        ("Ransomware.live (victims)", "Astino Berhad — revendiqué par qilin"),
        ("Ransomfeed.it", "Astino Berhad — claimed by qilin"),
        ("ThreatCluster", "Astino Berhad — claimed by qilin"),
    )

    veille.regrouper_dossiers(groupes)

    restants = [a for arts in groupes.values() for a in arts]
    assert len(restants) == 1
    assert restants[0].voix_independantes == 1        # une origine, pas trois
    assert restants[0].score == 6                     # aucun bonus de corroboration


def test_un_echo_social_ne_compte_pas_comme_voix():
    groupes = _titres(
        ("Dark Web Informer", "AnyDesk Admin Access to Unnamed German Company Allegedly for Sale"),
        ("Mastodon (infosec)", "AnyDesk Admin Access to Unnamed German Company Allegedly for Sale"),
    )

    veille.regrouper_dossiers(groupes)

    restants = [a for arts in groupes.values() for a in arts]
    assert len(restants) == 1
    assert restants[0].voix_independantes == 1
    assert restants[0].source != "Mastodon (infosec)"   # l'écho ne représente jamais l'histoire


def test_deux_entreprises_differentes_ne_sont_pas_le_meme_dossier():
    groupes = _titres(
        ("BleepingComputer", "Prada Data Breach Allegedly Exposes Over 3 Million Records"),
        ("Dark Web Informer", "Zapier Breach Exposes Customer Records, May Affect API Keys"),
    )

    assert veille.regrouper_dossiers(groupes) == 0
    assert sum(len(v) for v in groupes.values()) == 2


def test_une_fuite_et_une_arrestation_du_meme_nom_ne_fusionnent_pas():
    groupes = _titres(
        ("BleepingComputer", "Prada Data Breach Allegedly Exposes Over 3 Million Records"),
        ("The Hacker News", "Prada Arrested in Milan Over Hacking Charges"),
    )

    assert veille.regrouper_dossiers(groupes) == 0


def test_un_article_porte_par_une_cve_garde_son_sort():
    """La corroboration par CVE existe déjà : le dossier ne s'en mêle pas."""
    groupes = {}
    for src in ("GitHub Advisory", "NVD", "CISA KEV"):
        article = _article(f"CVE-2026-156503 exploité — vu par {src}", source=src)
        article.cves = ("CVE-2026-156503",)
        groupes.setdefault(src, []).append(article)

    assert veille.regrouper_dossiers(groupes) == 0
    assert sum(len(v) for v in groupes.values()) == 3


def test_le_dossier_nomme_l_entite_et_le_type():
    assert veille._dossier_entite("Hackers Test d0wnp0ur iPhone Exploit Kit") == "d0wnp0ur"
    assert veille._dossier_entite("AnyDesk Admin Access to a German Company") == "anydesk"
    assert veille._dossier_type("AnyDesk Admin Access for Sale") == "acces"
    assert veille._dossier_type("One in Three iPhones Exposed as d0wnp0ur Exploit Kit") == "kit"
    assert veille._dossier_type("Prada Data Breach Exposes 3 Million Records") == "fuite"


def test_un_groupe_vide_apres_regroupement_disparait():
    """Le rendu lit `kv[1][0].category` : une rubrique vidée faisait échouer le rapport."""
    groupes = _titres(
        ("BleepingComputer", 'New iOS exploit kit "d0wnp0ur" targets iPhones'),
        ("IT-Connect", "d0wnp0ur : ce kit de piratage cible les iPhone"),
    )

    veille.regrouper_dossiers(groupes)

    assert all(arts for arts in groupes.values())      # aucune rubrique vide
    assert sum(len(v) for v in groupes.values()) == 1
