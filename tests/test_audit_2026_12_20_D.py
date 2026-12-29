"""Sondes de l'audit D du 20 décembre 2026 : TAXII, RansomLook, ReDoS et plafonds."""
from __future__ import annotations

import json
import logging
import time
from datetime import date, datetime, timedelta, timezone
from uuid import UUID

import requests

import veille


class ReponseJSON:
    status_code = 200
    headers: dict = {}

    def __init__(self, charge):
        self._octets = json.dumps(charge).encode("utf-8")

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size=1):
        return iter([self._octets])

    def close(self):
        return None


class SessionTaxii:
    def __init__(self, pages):
        self.pages = list(pages)
        self.appels = []

    def get(self, url, params=None, **kwargs):
        self.appels.append({"url": url, "params": dict(params or {}), **kwargs})
        return ReponseJSON(self.pages.pop(0))


def _groupe(nom="Evil", ident=None, description="petit", modifie="2026-12-20T05:45:01.837Z"):
    ident = ident or str(UUID(int=1))
    return {"type": "intrusion-set", "id": f"intrusion-set--{ident}", "name": nom,
            "description": description, "modified": modifie}


def test_taxii_une_erreur_http_ne_recopie_pas_le_texte_brut(monkeypatch, caplog):
    """D-C1 : la phrase de statut qui reflète la cle ne doit pas entrer dans le rapport."""
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    sentinelle = "cle-pro-SECRETE-0123456789"

    class Reponse401:
        status_code = 401
        headers: dict = {}

        def raise_for_status(self):
            raise requests.HTTPError(f"401 Client Error: denied for key {sentinelle}",
                                     response=self)

        def close(self):
            return None

    class Session401:
        def get(self, *args, **kwargs):
            return Reponse401()

    with caplog.at_level(logging.WARNING):
        articles, erreur = veille.collect_ransomware_taxii(
            Session401(), datetime(2026, 12, 19, tzinfo=timezone.utc), set())

    assert articles == []
    assert erreur and "HTTP 401" in erreur
    assert sentinelle not in erreur
    assert sentinelle not in caplog.text
    assert sentinelle not in veille.render_html({}, [erreur], max_articles=100)
    assert sentinelle not in veille.render_text({}, [erreur], max_articles=100)


def test_le_retrait_des_balises_est_lineaire():
    """D-M1 : une longue suite de chevrons ne doit pas coûter un temps quadratique."""
    debut = time.perf_counter()
    resultat = veille._sans_balises("<" * 100_000)
    assert time.perf_counter() - debut < 1.0
    assert resultat == "<" * 100_000
    assert veille._sans_balises("<b>x</b>") == " x "

    debut = time.perf_counter()
    texte = veille._short_text({"title": "<" * 100_000, "summary": "", "tags": []})
    assert time.perf_counter() - debut < 1.0
    assert texte == "<" * 3_000


def test_taxii_borne_le_nom_et_refuse_un_identifiant_malforme(monkeypatch):
    """D-M2/D-m5 : nom démesuré hors rapport, identifiant non UUID avec saut de ligne rejeté."""
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    pages = [{"objects": [
        _groupe("A" * 301, str(UUID(int=2))),
        _groupe("B" * 300, str(UUID(int=3))),
        _groupe("Mauvais", "x\nFAKE L-2026-12-20"),
    ], "more": False}]
    articles, erreur = veille.collect_ransomware_taxii(
        SessionTaxii(pages), datetime(2026, 12, 19, tzinfo=timezone.utc), set())

    assert erreur is None
    assert len(articles) == 1
    assert len(articles[0].actors[0]) == 300
    assert "FAKE" not in articles[0].link
    assert "\n" not in articles[0].link


def test_taxii_normalise_alias_et_first_seen(monkeypatch):
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    objet = _groupe("Evil")
    objet["aliases"] = ["Valide\nAlias"]
    objet["first_seen"] = "2022-11-15\nFAKE"
    articles, erreur = veille.collect_ransomware_taxii(
        SessionTaxii([{"objects": [objet], "more": False}]),
        datetime(2026, 12, 19, tzinfo=timezone.utc), set())

    assert erreur is None and len(articles) == 1
    assert "\n" not in articles[0].detail
    assert "Valide Alias" in articles[0].detail
    assert "2022-11-15" in articles[0].detail


def test_taxii_deux_revisions_du_meme_jour_ont_deux_ancres(monkeypatch):
    """D-m4 : l'ancre porte l'horodatage complet, pas seulement la date."""
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    since = datetime(2026, 12, 19, tzinfo=timezone.utc)
    premier = _groupe("medusalocker", modifie="2026-12-20T05:45:01.837Z")
    premier_articles, _ = veille.collect_ransomware_taxii(
        SessionTaxii([{"objects": [premier], "more": False}]), since, set())
    second = _groupe("medusalocker", modifie="2026-12-20T09:00:00.000Z")
    seconds, erreur = veille.collect_ransomware_taxii(
        SessionTaxii([{"objects": [second], "more": False}]), since,
        {a.link for a in premier_articles})

    assert erreur is None and len(seconds) == 1
    assert seconds[0].link != premier_articles[0].link
    assert "#taxii-00000000-2026-12-20" in premier_articles[0].link


def test_taxii_ne_tronque_plus_en_silence_la_pagination(monkeypatch):
    """D-m3 : 20 pages encore incomplètes ou un curseur répété rendent une erreur."""
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    pages = [
        {"objects": [_groupe(f"G{i}", str(UUID(int=i + 1)))],
         "more": True, "next": f"jeton-{i + 1}"}
        for i in range(20)
    ]
    session = SessionTaxii(pages)
    articles, erreur = veille.collect_ransomware_taxii(
        session, datetime(2026, 12, 19, tzinfo=timezone.utc), set())

    assert len(session.appels) == 20
    assert len(articles) == 20
    assert erreur and "pagination incomplete" in erreur

    boucle = [
        {"objects": [_groupe("A", str(UUID(int=101)))], "more": True, "next": "meme"},
        {"objects": [_groupe("B", str(UUID(int=102)))], "more": True, "next": "meme"},
    ]
    session = SessionTaxii(boucle)
    articles, erreur = veille.collect_ransomware_taxii(
        session, datetime(2026, 12, 19, tzinfo=timezone.utc), set())
    assert len(session.appels) == 2
    assert articles and erreur and "pagination incomplete" in erreur


class SessionRansomLook:
    """Répond un post par jour demandé (daté du jour), sauf le jour en échec."""

    def __init__(self, posts_par_jour=1, en_echec=None, groupe="G", victime="Victime"):
        self.posts_par_jour = posts_par_jour
        self.en_echec = en_echec
        self.groupe = groupe
        self.victime = victime
        self.jours = []

    def get(self, url, params=None, **kwargs):
        jour = date.fromisoformat((params or {})["to"])
        self.jours.append(jour)
        if self.en_echec is not None and jour == self.en_echec:
            raise requests.ConnectionError("panne de reference")
        moment = (datetime.now(timezone.utc) - timedelta(minutes=5)
                  if jour == datetime.now(timezone.utc).date()
                  else datetime(jour.year, jour.month, jour.day, 12, tzinfo=timezone.utc))
        posts = []
        for i in range(self.posts_par_jour):
            posts.append({"group_name": self.groupe,
                          "post_title": f"{self.victime} {jour.isoformat()} {i}",
                          "discovered": moment.strftime("%Y-%m-%dT%H:%M:%SZ")})
        return ReponseJSON({"posts": posts})


def test_ransomlook_erreur_de_reference_garde_les_articles_recents(monkeypatch):
    """D-m1 : la référence est lue après la fenêtre récente, et un trou interdit tout pic."""
    maintenant = datetime.now(timezone.utc)
    reference = maintenant.date() - timedelta(days=63)
    session = SessionRansomLook(en_echec=reference)

    articles, erreur = veille.collect_ransomlook(
        session, maintenant - timedelta(hours=27), set())

    assert erreur and "ConnectionError" in erreur
    assert articles and not any(a.title.startswith("Ransomware claim surge:")
                                for a in articles)
    assert session.jours and session.jours[0] > reference
    assert reference in session.jours


def test_ransomlook_lit_la_fenetre_quotidienne_de_64_jours(monkeypatch):
    """D-m11 : le quotidien demande bien les 64 jours de référence."""
    maintenant = datetime.now(timezone.utc)
    session = SessionRansomLook(posts_par_jour=0)
    veille.collect_ransomlook(session, maintenant - timedelta(hours=27), set())

    assert len(session.jours) == 64
    assert min(session.jours) == maintenant.date() - timedelta(days=63)
    assert max(session.jours) == maintenant.date()


def test_ransomlook_ne_suit_pas_une_redirection_privee(monkeypatch):
    """D-m2 : une redirection vers 127.0.0.1 est refusée avant la requête interne."""
    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})

    class Reponse302:
        status_code = 302
        headers = {"Location": "https://127.0.0.1/interne"}

        def close(self):
            return None

    class SessionRedirection:
        def __init__(self):
            self.cibles = []

        def get(self, url, **kwargs):
            self.cibles.append(url)
            return Reponse302()

    session = SessionRedirection()
    articles, erreur = veille.collect_ransomlook(
        session, datetime.now(timezone.utc) - timedelta(hours=1), set())

    assert articles == []
    assert erreur and "non public" in erreur
    assert len(session.cibles) == 1
    assert session.cibles[0] == veille.RANSOMLOOK_POSTS_URL


def test_ransomlook_borne_les_noms_avant_le_lien(monkeypatch):
    """D-M2 : un nom de groupe ou de victime démesuré n'entre ni dans le lien ni du rapport."""
    monkeypatch.setattr(veille, "ALERT_MODE", True)
    maintenant = datetime.now(timezone.utc)
    for groupe, victime in (("A" * 1_000_000, "Victime"), ("G", "V" * 1_000_000)):
        articles, erreur = veille.collect_ransomlook(
            SessionRansomLook(groupe=groupe, victime=victime),
            maintenant - timedelta(hours=1), set())
        assert erreur is None
        assert articles == []


def test_ransomlook_budget_global_borne_la_collecte(monkeypatch):
    """D-M3 : le nombre total de relevés est plafonné, avec une erreur explicite."""
    monkeypatch.setattr(veille, "MAX_RANSOMLOOK_RELEVES", 5)
    session = SessionRansomLook(posts_par_jour=2)
    articles, erreur = veille.collect_ransomlook(
        session, datetime.now(timezone.utc) - timedelta(hours=27), set())

    assert erreur and "budget" in erreur
    assert len(session.jours) < 10
    assert articles  # les jours récents déjà lus restent publiés


def test_ransomlook_budget_de_temps_borne_la_collecte(monkeypatch):
    """D-M3 : une échéance déjà dépassée arrête la collecte avant toute requête."""
    monkeypatch.setattr(veille, "MAX_RANSOMLOOK_SECONDES", -1)
    session = SessionRansomLook(posts_par_jour=1)
    articles, erreur = veille.collect_ransomlook(
        session, datetime.now(timezone.utc) - timedelta(hours=1), set())

    assert articles == []
    assert erreur and "budget" in erreur
    assert session.jours == []


def test_le_filtre_cryptique_est_insensible_a_la_casse_sans_prendre_alibaba():
    """D-m6 : même traitement selon la casse, sans faire tomber les noms légitimes."""
    assert veille.qualite_libelle_revendication("baaajai") == "cryptique"
    assert veille.qualite_libelle_revendication("Baaajai") == "cryptique"
    assert veille.qualite_libelle_revendication("aaqabay") == "cryptique"
    assert veille.qualite_libelle_revendication("Alibaba") == ""
    assert veille.qualite_libelle_revendication("alibaba") == ""
    assert veille.qualite_libelle_revendication("Leclerc") == ""
    assert veille.qualite_libelle_revendication("leclerc") == ""


def test_ransomlook_deduplique_entre_fenetre_recente_et_reference(monkeypatch):
    """Revue 1859 : une même revendication rendue dans les deux fenêtres ne compte qu'une fois."""
    maintenant = datetime.now(timezone.utc)

    class SessionRepetee:
        def get(self, url, params=None, **kwargs):
            post = {"group_name": "G", "post_title": "Meme Victime",
                    "discovered": (maintenant - timedelta(minutes=5)).strftime(
                        "%Y-%m-%dT%H:%M:%SZ")}
            return ReponseJSON({"posts": [post]})

    articles, erreur = veille.collect_ransomlook(
        SessionRepetee(), maintenant - timedelta(hours=27), set())

    assert erreur is None
    assert len(articles) == 1
    assert len({a.link for a in articles}) == 1
