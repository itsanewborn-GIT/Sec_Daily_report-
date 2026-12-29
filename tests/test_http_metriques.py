"""Mesure du trafic HTTP : agrégats par hôte, sans journaliser d'URL complète."""
from __future__ import annotations

import json
import logging

import requests

import veille


class _Reponse:
    def __init__(self, code, entetes=None):
        self.status_code = code
        self.headers = entetes or {}


def test_adaptateur_mesure_par_hote_sans_url_ni_secret(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    veille._evenement_debut("daily")
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send",
                        lambda self, request, **kwargs: _Reponse(
                            304, {"ETag": '"abc"', "Content-Length": "123"}))
    session = veille.create_session()
    requete = requests.Request("GET", "https://exemple.test/chemin?token=secret").prepare()
    reponse = session.get_adapter(requete.url).send(requete, stream=True)
    assert reponse.status_code == 304
    veille._enregistrer_metriques_http()
    texte = (tmp_path / veille.HTTP_METRICS_FILE).read_text(encoding="utf-8")
    assert "secret" not in texte and "/chemin" not in texte
    donnees = json.loads(texte)
    hote = donnees["passages"][0]["hotes"]["exemple.test"]
    assert hote["requetes"] == 1 and hote["non_modifiees_304"] == 1
    assert hote["etag"] == 1 and hote["octets_annonces"] == 123
    assert hote["concurrence_max"] == 1
    endpoints = donnees["passages"][0]["endpoints"]
    assert len(endpoints) == 1
    detail = next(iter(endpoints.values()))
    assert detail["hote"] == "exemple.test" and detail["requetes"] == 1
    assert veille.historique_metriques_http()[0]["hotes"]["exemple.test"]["requetes"] == 1


def test_un_content_length_illisible_est_ignore_et_journalise(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    veille._evenement_debut("daily")
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send",
                        lambda self, request, **kwargs: _Reponse(
                            200, {"Content-Length": "illisible"}))
    session = veille.create_session()
    requete = requests.Request("GET", "https://exemple.test/chemin").prepare()
    with caplog.at_level(logging.DEBUG, logger="noursecbot"):
        reponse = session.get_adapter(requete.url).send(requete, stream=True)
    assert reponse.status_code == 200
    veille._enregistrer_metriques_http()
    donnees = json.loads((tmp_path / veille.HTTP_METRICS_FILE).read_text(encoding="utf-8"))
    hote = donnees["passages"][0]["hotes"]["exemple.test"]
    assert hote["requetes"] == 1 and hote["octets_annonces"] == 0
    assert "Content-Length illisible" in caplog.text


def test_une_erreur_reseau_est_comptee_sans_la_requete(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    veille._evenement_debut("alert")
    def panne(self, request, **kwargs):
        raise requests.ConnectionError("https://exemple.test/?token=secret")
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", panne)
    requete = requests.Request("GET", "https://secret.test/x").prepare()
    try:
        veille._AdaptateurHTTPMesure().send(requete)
        raise AssertionError("erreur attendue")
    except requests.ConnectionError:
        pass
    assert veille._HTTP_METRIQUES["secret.test"]["erreurs_reseau"] == 1
    assert veille._HTTP_ACTIFS["secret.test"] == 0


def test_garde_du_cache_conditionnel_refuse_les_reponses_non_stockables():
    class R:
        def __init__(self, code=200, **entetes):
            self.status_code = code
            self.headers = entetes

    assert veille.cache_conditionnel_acceptable("GET", R(ETag='"v1"'), b"corps")
    assert veille.entetes_conditionnels({"etag": '"v1"', "last_modified": "date"}) == {
        "If-None-Match": '"v1"', "If-Modified-Since": "date"}
    assert not veille.cache_conditionnel_acceptable("POST", R(ETag='"v1"'), b"x")
    assert not veille.cache_conditionnel_acceptable("GET", R(code=500, ETag='"v1"'), b"x")
    assert not veille.cache_conditionnel_acceptable(
        "GET", R(**{"Cache-Control": "private, no-store", "ETag": '"v1"'}), b"x")
    assert not veille.cache_conditionnel_acceptable("GET", R(**{"ETag": '"v1"'}), b"x" * 11,
                                                     taille_max=10)
    assert not veille.cache_conditionnel_acceptable("GET", R(), b"x")
