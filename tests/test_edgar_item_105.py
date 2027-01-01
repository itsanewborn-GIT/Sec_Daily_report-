"""Collecteur EDGAR Item 1.05 : plage de dates, `items`, pagination et liens.

Le flux `getcurrent` ne sert que les dépôts les plus récents — 100 entrées couvrent 1 h 28,
mesuré le 1er janvier 2027 — donc un passage quotidien y perdait tout Item 1.05 publié en
dehors de cette heure. Le collecteur interroge la recherche plein texte d'EDGAR sur une plage
de dates et lit `items`, qui dit quelles rubriques le formulaire déclare réellement.

Les charges utiles de ce fichier reprennent la forme réelle du service (`hits.total` en
objet, `_id` « accession:fichier », `items` par document), sans aucune donnée personnelle :
les sociétés sont fictives, comme les adresses de contact des autres tests.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

import veille

JOUR = (datetime.now(timezone.utc) - timedelta(hours=6)).date().isoformat()


def depot(accession="0000000001-26-000001", societe="Example Corp", items=("1.05",),
          fichier="doc.htm", forme="8-K", type_fichier="8-K", date=None, cik="0000000001"):
    """Un résultat de recherche, tel que le service le rend."""
    source = {
        "ciks": [cik], "adsh": accession,
        "display_names": [f"{societe}  (CIK {cik})"],
        "file_date": date or JOUR, "form": forme,
        "file_type": type_fichier, "items": list(items),
    }
    return {"_id": f"{accession}:{fichier}", "_source": source}


def charge(hits, total=None):
    """Réponse de recherche : `total` par défaut au nombre de résultats de la page."""
    return {"took": 1, "timed_out": False,
            "hits": {"total": {"value": len(hits) if total is None else total,
                               "relation": "eq"},
                     "hits": list(hits)}}


class Reponse:
    status_code = 200

    def __init__(self, donnees, code=200, url=None):
        self.donnees = donnees
        self.status_code = code
        self.url = url or veille.EDGAR_RECHERCHE
        self.headers = {}

    def raise_for_status(self):
        if self.status_code >= 400:
            raise veille.requests.HTTPError(
                f"{self.status_code} Client Error: Forbidden for url: {self.url}",
                response=self)

    def iter_content(self, chunk_size=1):
        return iter([json.dumps(self.donnees).encode("utf-8")])

    def close(self):
        return None


class Session:
    """Session factice : rend les réponses dans l'ordre et retient les URL demandées."""

    def __init__(self, *reponses):
        self.reponses = list(reponses)
        self.urls: list[str] = []
        self.entetes: list[dict] = []

    def get(self, url, timeout=None, headers=None, stream=None, **kwargs):
        self.urls.append(url)
        self.entetes.append(dict(headers or {}))
        if len(self.reponses) > 1:
            return self.reponses.pop(0)
        return self.reponses[0]


def collecter(session, jours=1):
    return veille.collect_edgar_item_105(
        session, datetime.now(timezone.utc) - timedelta(days=jours))


# --- fenêtre et requête -------------------------------------------------------------------

def test_l_url_de_recherche_encode_l_espace_sans_plus():
    """`urlencode` seul écrit `+` pour l'espace, et la recherche répond alors 500.

    Mesure du 1er janvier 2027, même plage : 500 avec `q=%22Item+1.05%22`, 200 avec
    `q=%22Item%201.05%22`. Le détail est invisible dans le code, d'où ce test.
    """
    url = veille._url_recherche_edgar(
        datetime(2026, 12, 25, tzinfo=timezone.utc),
        datetime(2027, 1, 1, tzinfo=timezone.utc))

    assert "q=%22Item%201.05%22" in url and "+" not in url
    assert "forms=8-K" in url and "dateRange=custom" in url
    assert "startdt=2026-12-25" in url and "enddt=2027-01-01" in url
    assert "from=0" in url


def test_l_url_de_recherche_pagine_par_from():
    url = veille._url_recherche_edgar(
        datetime(2026, 12, 25, tzinfo=timezone.utc),
        datetime(2027, 1, 1, tzinfo=timezone.utc), 100)

    assert "from=100" in url


def test_un_depot_du_dimanche_est_vu_au_passage_du_lundi():
    """La fenêtre du rapport (27 h) manquerait un dépôt de la veille au soir."""
    dimanche = (datetime.now(timezone.utc) - timedelta(days=3)).date().isoformat()
    session = Session(Reponse(charge([depot(date=dimanche)])))

    articles, erreur = collecter(session, jours=1)

    assert erreur is None and len(articles) == 1, "EDGAR_DAYS élargit la fenêtre"


def test_un_depot_plus_vieux_que_la_fenetre_est_ecarte():
    vieux = (datetime.now(timezone.utc) - timedelta(days=veille.EDGAR_DAYS + 2)).date().isoformat()
    session = Session(Reponse(charge([depot(date=vieux)])))

    articles, erreur = collecter(session)

    assert erreur is None and articles == []


def test_la_fenetre_ne_descend_jamais_sous_celle_du_rapport(monkeypatch):
    monkeypatch.setattr(veille, "EDGAR_DAYS", 1)
    session = Session(Reponse(charge([depot()])))

    veille.collect_edgar_item_105(session, datetime.now(timezone.utc) - timedelta(days=5))

    assert "startdt=" + (datetime.now(timezone.utc) - timedelta(days=5)).date().isoformat() \
        in session.urls[0]


# --- lecture de la charge utile -----------------------------------------------------------

def test_le_total_est_lu_dans_les_deux_formes():
    """Entier dans l'ancien index, objet `{"value": …}` depuis — mesuré le 1er janvier 2027."""
    assert veille._total_edgar({"total": 6}) == 6
    assert veille._total_edgar({"total": {"value": 6, "relation": "eq"}}) == 6
    assert veille._total_edgar({"total": {"relation": "eq"}}) == 0
    assert veille._total_edgar({"total": "illisible"}) == 0
    assert veille._total_edgar({}) == 0


def test_une_entree_sans_items_est_gardee_et_une_autre_rubrique_est_ecartee():
    """`items` absent : la recherche a jugé. `items` présent : c'est lui qui tranche."""
    sans_items = depot(accession="0000000001-26-000010", societe="Sans Items")
    sans_items["_source"].pop("items")
    autre = depot(accession="0000000001-26-000011", societe="Autre Rubrique", items=("2.02",))
    session = Session(Reponse(charge([sans_items, autre])))

    articles, _ = collecter(session)

    assert [a.title.split(" — ")[0] for a in articles] == ["Sans Items"]


def test_un_exhibit_qui_mentionne_l_item_ne_fait_pas_un_depot():
    """Mesure du 1er janvier 2027 : Soluna Holdings (items 1.01, 9.01) ressortait par son EX-10.1."""
    session = Session(Reponse(charge([
        depot(accession="0000000001-26-000020", societe="Soluna Holdings",
              items=("1.01", "3.02", "8.01", "9.01"), fichier="ex10-1.htm",
              type_fichier="EX-10.1"),
        depot(accession="0000000001-26-000021", societe="Alphabet Inc.", items=("1.05",)),
    ])))

    articles, _ = collecter(session)

    assert [a.title.split(" — ")[0] for a in articles] == ["Alphabet Inc."]


def test_un_depot_servi_deux_fois_garde_la_forme_principale():
    """Le même dépôt revient une fois par document : lier un exhibit serait trompeur."""
    exhibit = depot(accession="0000000001-26-000030", societe="Double Corp",
                    items=("1.05",), fichier="ex99-1.htm", type_fichier="EX-99.1")
    principal = depot(accession="0000000001-26-000030", societe="Double Corp",
                      items=("1.05",), fichier="doc8k.htm")
    session = Session(Reponse(charge([exhibit, principal])))

    articles, _ = collecter(session)

    assert len(articles) == 1, "un seul article par dépôt"
    assert articles[0].link.endswith("/doc8k.htm")


def test_le_lien_pointe_le_document_principal_dans_les_archives():
    session = Session(Reponse(charge([
        depot(accession="0001652044-26-000091", societe="Alphabet Inc.",
              fichier="goog-20261224.htm", cik="0001652044")])))

    articles, _ = collecter(session)

    assert articles[0].link == (
        "https://www.sec.gov/Archives/edgar/data/1652044/"
        "000165204426000091/goog-20261224.htm")


def test_la_societe_perd_la_queue_cik_et_le_titre_nomme_la_rubrique():
    session = Session(Reponse(charge([depot(societe="AGCO CORP /DE")])))

    articles, _ = collecter(session)

    assert articles[0].title == "AGCO CORP /DE — 8-K, Item 1.05"
    assert "CIK" not in articles[0].title
    assert "rubriques déclarées : 1.05" in articles[0].detail
    assert articles[0].date.tzinfo is not None, "date naïve : comparée à une fenêtre UTC"


def test_une_divulgation_edgar_garde_sa_priorite_d_alerte():
    """`incident_officiel` n'est posé que par `collect_rss` : un collecteur doit le poser."""
    session = Session(Reponse(charge([depot()])))

    articles, _ = collecter(session)

    assert articles[0].incident_officiel is True
    assert articles[0].source == veille.SOURCE_EDGAR
    assert articles[0].score >= veille.SOURCE_WEIGHTS[veille.SOURCE_EDGAR]


# --- pagination, plafond, pannes ----------------------------------------------------------

def test_la_pagination_suit_le_total_jusqu_a_la_derniere_page(monkeypatch):
    monkeypatch.setattr(veille, "EDGAR_MAX_DEPOTES", 200)
    page1 = [depot(accession=f"0000000001-26-00{i:04d}", societe=f"Societe {i}")
             for i in range(100)]
    page2 = [depot(accession=f"0000000001-26-01{i:04d}", societe=f"Suite {i}")
             for i in range(20)]
    session = Session(Reponse(charge(page1, total=120)), Reponse(charge(page2, total=120)))

    articles, erreur = collecter(session)

    assert erreur is None and len(articles) == 120
    assert len(session.urls) == 2 and "from=100" in session.urls[1]


def test_le_plafond_de_requetes_arrete_une_pagination_qui_n_avance_pas(monkeypatch):
    """Un service qui resservirait la même page ne doit pas boucler sans fin."""
    monkeypatch.setattr(veille, "EDGAR_MAX_REQUETES", 3)
    session = Session(Reponse(charge([depot()], total=500)))

    articles, erreur = collecter(session)

    assert erreur is None and len(articles) == 1, "le dépôt est dédupliqué"
    assert len(session.urls) == 3, "le plafond de requêtes ferme la boucle"


def test_un_403_de_la_sec_rend_une_erreur_nommee_sans_repli(monkeypatch):
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.delenv("EMAIL_USER", raising=False)
    session = Session(Reponse({}, code=403))

    articles, erreur = collecter(session)

    assert articles == []
    assert erreur == f"{veille.SOURCE_EDGAR}: 403 SEC : outil non déclaré"
    assert len(session.urls) == 1, "aucun second agent : la SEC refuse les deux"


def test_la_recherche_recoit_l_agent_declare(monkeypatch):
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.setenv("EMAIL_USER", "veille@exemple.test")
    session = Session(Reponse(charge([depot()])))

    collecter(session)

    assert session.entetes[0]["User-Agent"] == veille.agent_declare()
    assert session.entetes[0]["Accept"] == "application/json"


def test_une_charge_utile_inattendue_ne_leve_pas():
    session = Session(Reponse({"hits": "inattendu"}))

    articles, erreur = collecter(session)

    assert articles == [] and erreur and erreur.startswith(veille.SOURCE_EDGAR)


def test_edgar_est_declare_comme_collecteur_et_pese_comme_avant():
    """Le nom de la source ne change pas : poids, lien et liste officielle la suivent."""
    assert veille.SOURCE_EDGAR in veille.EXTRA_SOURCE_NAMES
    assert veille.SOURCE_EDGAR in veille.SOURCE_WEIGHTS
    assert veille.SOURCE_EDGAR in veille.SOURCE_LINKS
    assert veille.SOURCE_EDGAR in veille.OFFICIAL_INCIDENT_SOURCES
    assert dict(veille.COLLECTEURS)[veille.SOURCE_EDGAR] is not None
