"""Le PRO Ransomware.live est du TAXII 2.1 : profils de groupes, pagines et incrementaux."""
import json
from datetime import datetime, timezone

import veille


class _Reponse:
    def __init__(self, charge, status=200):
        self._charge = charge
        self.status_code = status
        self.headers = {}

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size=1):
        return iter([json.dumps(self._charge).encode("utf-8")])

    def close(self):
        return None


class _Session:
    def __init__(self, pages):
        self.pages = list(pages)
        self.appels = []

    def get(self, url, params=None, **kwargs):
        self.appels.append({"url": url, "params": dict(params or {}),
                            "headers": dict(kwargs.get("headers") or {})})
        return _Reponse(self.pages.pop(0))


def _groupe(nom, ident, description="", modifie="2026-12-20T05:45:01.837Z"):
    return {"type": "intrusion-set", "id": f"intrusion-set--{ident}", "name": nom,
            "description": description, "modified": modifie,
            "aliases": ["Meduzalocker"], "first_seen": "2022-11-15T00:00:00.000Z"}


def test_le_taxii_rend_un_profil_de_groupe_et_ignore_le_reste(monkeypatch):
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    session = _Session([{"objects": [
        _groupe("medusalocker", "b5bba8c9-7b86-5abb-8513-a01ecee50af0",
                "MedusaLocker a revendique 223 victimes en 7 jours ; victimes masquees."),
        {"type": "attack-pattern", "id": "attack-pattern--x", "name": "Technique"},
        {"type": "indicator", "id": "indicator--y", "name": "indicateur"},
    ], "more": False}])
    since = datetime(2026, 12, 19, 16, 17, tzinfo=timezone.utc)

    articles, erreur = veille.collect_ransomware_taxii(session, since, set())

    assert erreur is None
    assert len(articles) == 1
    a = articles[0]
    assert a.source == veille.SOURCE_RANSOMWARE_TAXII
    assert a.title == "Ransomware.live group profile: medusalocker"
    assert "223 victimes" in a.detail and "Aliases: Meduzalocker" in a.detail
    assert "#taxii-b5bba8c9-2026-12-20" in a.link
    assert a.date == datetime(2026, 12, 20, 5, 45, 1, 837000, tzinfo=timezone.utc)

    appel = session.appels[0]
    assert appel["url"] == veille.RANSOMWARE_TAXII_OBJECTS
    assert appel["headers"]["X-Api-Key"] == "cle-test"
    assert appel["headers"]["Accept"] == "application/taxii+json;version=2.1"
    assert appel["params"]["added_after"] == "2026-12-19T16:17:00Z"

    assert veille.collect_ransomware_taxii(
        _Session([{"objects": [], "more": False}]), since, {a.link})[0] == []


def test_le_taxii_refuse_une_redirection_avec_la_cle(monkeypatch):
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    appels = []

    class _Redirection:
        def get(self, url, params=None, headers=None, **kwargs):
            appels.append({"url": url, "headers": dict(headers or {}),
                           "allow_redirects": kwargs.get("allow_redirects")})
            return _Reponse({"objects": []}, status=302)

    articles, erreur = veille.collect_ransomware_taxii(
        _Redirection(), datetime(2026, 12, 19, tzinfo=timezone.utc), set())

    assert articles == []
    assert "HTTP 302" in (erreur or "")
    assert len(appels) == 1
    assert appels[0]["allow_redirects"] is False
    assert appels[0]["headers"]["X-Api-Key"] == "cle-test"


def test_le_taxii_accepte_une_page_vide_sans_cle_objects(monkeypatch):
    """TAXII 2.1 omet objects quand rien ne correspond : {"more": false} est valide."""
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    session = _Session([{"more": False}])

    articles, erreur = veille.collect_ransomware_taxii(
        session, datetime(2026, 12, 21, 22, 0, tzinfo=timezone.utc), set())

    assert articles == [] and erreur is None
    assert len(session.appels) == 1


def test_le_taxii_accepte_une_enveloppe_vide_qui_pagine_encore(monkeypatch):
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    session = _Session([{"more": True, "next": "suite"},
                        {"objects": [], "more": False}])

    articles, erreur = veille.collect_ransomware_taxii(
        session, datetime(2026, 12, 21, 22, 0, tzinfo=timezone.utc), set())

    assert articles == [] and erreur is None
    assert len(session.appels) == 2
    assert session.appels[1]["params"]["next"] == "suite"


def test_un_format_taxii_invalide_reste_une_erreur_journalisee(monkeypatch, caplog):
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    session = _Session([{"objects": {"pas": "une liste"}, "more": False}])

    with caplog.at_level("WARNING"):
        articles, erreur = veille.collect_ransomware_taxii(
            session, datetime(2026, 12, 21, 22, 0, tzinfo=timezone.utc), set())

    assert articles == [] and "format inattendu" in (erreur or "")
    assert any("format inattendu" in entree.getMessage() for entree in caplog.records)


def test_le_taxii_suit_next_jusqu_a_more_false(monkeypatch):
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-test")
    page1 = {"objects": [_groupe("premier", "11111111-1111-1111-1111-111111111111")],
             "more": True, "next": "jeton-2"}
    page2 = {"objects": [_groupe("second", "22222222-2222-2222-2222-222222222222")],
             "more": False}
    session = _Session([page1, page2])

    articles, erreur = veille.collect_ransomware_taxii(
        session, datetime(2026, 12, 19, tzinfo=timezone.utc), set())

    assert erreur is None and len(articles) == 2
    assert len(session.appels) == 2
    assert "next" not in session.appels[0]["params"]
    assert session.appels[1]["params"]["next"] == "jeton-2"
    assert {a.title for a in articles} == {
        "Ransomware.live group profile: premier", "Ransomware.live group profile: second"}


def test_le_taxii_sans_cle_ne_fait_aucune_requete(monkeypatch):
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "")

    class _Interdit(_Session):
        def get(self, *a, **k):
            raise AssertionError("aucune requete sans cle")

    articles, erreur = veille.collect_ransomware_taxii(
        _Interdit([]), datetime.now(timezone.utc), set())

    assert articles == [] and erreur is None
