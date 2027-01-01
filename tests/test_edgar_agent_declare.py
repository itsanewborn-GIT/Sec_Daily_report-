"""Agent déclaré pour les hôtes qui l'exigent : SEC EDGAR (403 « outil non déclaré »).

Mesures du 1er janvier 2027, même URL `www.sec.gov/cgi-bin/browse-edgar?…output=atom`, une
requête par seconde : 403 pour le défaut de `requests`, 403 pour `Python-urllib`, 403 pour une
chaîne `Mozilla/5.0 … Chrome/122`, 403 pour l'agent de lecteur qui porte l'URL du projet
(`SecDailyBrief/1.0 (+https://github.com/…)`, la forme recommandée par la RFC 9110), et **200**
pour `SecDailyBrief/1.0 (contact@exemple.be)`.

D'où trois règles vérifiées ici : le contact vient de la configuration et n'est jamais écrit
en dur ; seuls les hôtes de `HOTES_AGENT_DECLARE` reçoivent cet agent ; et un 403 sur ces
hôtes ne déclenche aucun second agent, la SEC refusant d'avance le navigateur imité comme
l'URL du projet.
"""
from __future__ import annotations

import logging
import re

import pytest

import veille

#: Adresse de test : domaine réservé par la RFC 2606, aucune donnée personnelle au dépôt.
CONTACT = "veille@exemple.test"
SEC_URL = ("https://www.sec.gov/cgi-bin/browse-edgar?action=getcurrent&type=8-K"
           "&company=&dateb=&owner=include&count=100&output=atom")


@pytest.fixture
def contact(monkeypatch):
    """Le contact tel que le lanceur le remet au moteur : par l'environnement."""
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.setenv("EMAIL_USER", CONTACT)
    return CONTACT


@pytest.fixture
def sans_contact(monkeypatch):
    """Aucun contact d'où que ce soit : le moteur ne doit rien inventer."""
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.delenv("EMAIL_USER", raising=False)


class Reponse:
    """Réponse minimale : ce que `fetch_feed` lit vraiment, rien de plus."""

    status_code = 200
    url = ""

    def __init__(self, code: int = 200, url: str = ""):
        self.status_code = code
        self.url = url
        self.headers = {}
        self.fermee = False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise veille.requests.HTTPError(
                f"{self.status_code} Client Error: Forbidden for url: {self.url}",
                response=self)

    def iter_content(self, chunk_size=1):
        return iter([b"<rss version='2.0'></rss>"])

    def close(self):
        self.fermee = True


class Session:
    """Session factice : enregistre les en-têtes réellement envoyés."""

    def __init__(self, codes=(200,)):
        self.codes = list(codes)
        self.appels: list[dict] = []

    def get(self, url, timeout=None, headers=None, stream=None, **kwargs):
        self.appels.append(dict(headers or {}))
        code = self.codes[min(len(self.appels), len(self.codes)) - 1]
        return Reponse(code, url)


def test_l_agent_declare_ne_porte_que_le_nom_du_logiciel_et_un_contact(contact):
    """L'URL du projet dans l'agent ramène le 403 mesuré : elle n'a rien à y faire."""
    agent = veille.agent_declare()

    assert agent == f"SecDailyBrief/{veille.AGENT_DECLARE_VERSION} ({CONTACT})"
    assert "@" in agent
    # Un seul espace : celui qui ouvre le commentaire. Rien d'autre dans l'agent.
    assert agent.count(" ") == 1
    assert "http" not in agent.lower() and "github" not in agent.lower()
    assert "example.com" not in agent and "@gmail" not in agent.lower()


@pytest.mark.parametrize("valeur", [
    "",
    "https://github.com/itsanewborn-GIT/Sec_Daily_report-",
    "veille@exemple",                  # pas de domaine de premier niveau
    "deux mots@exemple.test",          # un espace casserait l'en-tête
    "veille@exemple.test (bureau)",    # une parenthèse fermerait le commentaire trop tôt
])
def test_un_contact_invalide_n_est_jamais_declare(monkeypatch, valeur):
    """Un agent qui déclare n'importe quoi est refusé : mieux vaut ne rien déclarer."""
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.setenv("EMAIL_USER", valeur)

    assert veille.contact_declare() is None
    assert veille.agent_declare() is None


def test_sans_contact_aucune_adresse_n_est_inventee(sans_contact):
    assert veille.contact_declare() is None
    assert veille.agent_declare() is None


def test_le_contact_remis_par_le_lanceur_est_lu_aussi(monkeypatch):
    """Dans l'application, EMAIL_USER quitte l'environnement pour `SECRETS_RECUS`."""
    monkeypatch.delenv("EMAIL_USER", raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"EMAIL_USER": CONTACT})

    assert veille.agent_declare() == f"SecDailyBrief/{veille.AGENT_DECLARE_VERSION} ({CONTACT})"


def test_l_agent_declare_couvre_l_hote_et_ses_sous_domaines():
    assert veille._hote_agent_declare("www.sec.gov")
    assert veille._hote_agent_declare("sec.gov")
    assert veille._hote_agent_declare("efts.sec.gov")
    assert veille._hote_agent_declare("WWW.SEC.GOV.")
    # Une étiquette entière : un domaine qui se contente de finir par le nom ne compte pas.
    assert not veille._hote_agent_declare("notsec.gov.exemple.test")
    assert not veille._hote_agent_declare("exemple.test")
    assert not veille._hote_agent_declare("")


def test_seul_l_hote_declare_recoit_cet_agent(contact):
    """Les 190 autres flux gardent l'identité de `create_session()`."""
    session = Session()

    veille.fetch_feed(session, SEC_URL)
    veille.fetch_feed(session, "https://exemple.test/feed/")

    assert session.appels[0]["User-Agent"] == veille.agent_declare()
    assert "User-Agent" not in session.appels[1]


def test_un_403_de_la_sec_ne_declenche_aucun_second_agent(contact):
    """Le repli navigateur et le repli « URL du projet » sont refusés tous les deux."""
    session = Session(codes=(403, 200))

    with pytest.raises(veille.requests.HTTPError):
        veille.fetch_feed(session, SEC_URL)

    assert len(session.appels) == 1, "un seul agent : celui qui se nomme"
    assert session.appels[0]["User-Agent"] == veille.agent_declare()


def test_reader_only_ne_remplace_pas_l_agent_declare(contact):
    """Le repli « aucune entrée » ne doit pas renvoyer l'URL du projet à la SEC."""
    session = Session()

    veille.fetch_feed(session, SEC_URL, reader_only=True)

    assert session.appels[0]["User-Agent"] == veille.agent_declare()
    assert veille.FEED_READER_UA != veille.agent_declare()


def test_sans_contact_le_sec_ne_recoit_que_l_agent_par_defaut(sans_contact):
    """Rien à déclarer : un seul essai, sous l'agent ordinaire, et le journal le dit."""
    session = Session(codes=(403,))

    with pytest.raises(veille.requests.HTTPError):
        veille.fetch_feed(session, SEC_URL)

    assert len(session.appels) == 1
    assert "User-Agent" not in session.appels[0]


def test_l_absence_de_contact_est_journalisee(sans_contact, caplog):
    with caplog.at_level(logging.WARNING, logger="noursecbot"):
        with pytest.raises(veille.requests.HTTPError):
            veille.fetch_feed(Session(codes=(403,)), SEC_URL)

    assert "aucun contact à déclarer" in caplog.text
    # L'hôte de la SEC est nommé dans le journal : on cherche le nom, pas une URL à sous-chaîne.
    assert re.search(r"www\.sec\.gov", caplog.text)


def test_un_403_ailleurs_garde_le_repli_d_agent():
    """La correction ne doit pas retirer le repli qui débloque Schneier, NVISO, Hackmageddon."""
    session = Session(codes=(403, 200))

    reponse = veille.fetch_feed(session, "https://exemple.test/feed/")

    assert reponse.donnees.startswith(b"<rss")
    assert len(session.appels) == 2
    assert session.appels[1]["User-Agent"] == veille.FEED_READER_UA


def test_la_raison_courte_nomme_le_403_de_la_sec(sans_contact):
    """Sans cette raison, le 403 restait compté comme une « reprise réseau »."""
    erreur = veille.requests.HTTPError(
        f"403 Client Error: Forbidden for url: {SEC_URL}", response=Reponse(403, SEC_URL))

    assert veille._raison_courte(erreur) == "403 SEC : outil non déclaré"


def test_un_hote_qui_contient_sec_gov_ne_passe_pas_pour_la_sec():
    """« sec.gov » cherché dans la phrase classerait `notsec.gov.example` comme la SEC."""
    erreur = veille.requests.HTTPError(
        "403 Client Error: Forbidden for url: https://notsec.gov.example/feed/")

    assert veille._raison_courte(erreur) == "HTTP 403"
    assert veille._hotes_cites(str(erreur)) == ["notsec.gov.example"]


def test_la_raison_courte_distingue_une_declaration_refusee(contact):
    """Un contact déclaré et un 403 quand même : ce n'est plus une déclaration manquante."""
    erreur = veille.requests.HTTPError(
        f"403 Client Error: Forbidden for url: {SEC_URL}", response=Reponse(403, SEC_URL))

    assert veille._raison_courte(erreur) == "403 SEC : agent déclaré refusé"


def test_un_403_ordinaire_reste_un_http_403():
    """Le cas SEC ne doit pas absorber les 403 des autres sources."""
    erreur = veille.requests.HTTPError("403 Client Error: Forbidden for url: https://exemple.test/x")

    assert veille._raison_courte(erreur) == "HTTP 403"


def test_les_deux_hotes_de_la_source_edgar_sont_couverts():
    """Garde-fou : la recherche et les Archives de la SEC sont derrière la règle déclarée."""
    url = veille._url_recherche_edgar(
        veille.datetime(2026, 12, 25, tzinfo=veille.timezone.utc),
        veille.datetime(2027, 1, 1, tzinfo=veille.timezone.utc))

    assert veille.urlsplit(url).hostname == "efts.sec.gov"
    assert veille._hote_agent_declare(veille.urlsplit(url).hostname or "")
    assert "8-K" in url and "startdt=2026-12-25" in url
    assert veille._hote_agent_declare(
        veille.urlsplit(veille.SOURCE_LINKS[veille.SOURCE_EDGAR]).hostname or "")
