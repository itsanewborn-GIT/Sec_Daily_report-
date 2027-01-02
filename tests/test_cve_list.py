"""CVE List (cvelistV5) : les CVE nouvelles, filtrées à l'entrée.

La source comble le trou constaté le 2 janvier 2027 : CVE-2026-103616 (Bouncy Castle, 4.6)
était absente de GitHub Advisory, pas encore ingérée par NVD, et absente du miroir CIRCL ;
seule la CVE List l'avait, quatre minutes après publication. Comme le flux pèse ~269 fiches
par jour, le collecteur trie à l'entrée : plancher CVSS, pile détectée, ou mot-clé surveillé.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

import veille


class _Reponse:
    headers: dict[str, str] = {}

    def __init__(self, charge, code: int = 200):
        self.status_code = code
        self._corps = json.dumps(charge).encode() if not isinstance(charge, bytes) else charge

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._corps

    def close(self):
        return None


def _fiche(cve: str, cvss: float | None, description: str = "A flaw was found.",
           vendor: str = "Acme", product: str = "Widget") -> dict:
    maintenant = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    conteneur = {
        "title": description[:60],
        "descriptions": [{"lang": "en", "value": description}],
        "affected": [{"vendor": vendor, "product": product}],
        "references": [{"url": f"https://example.test/{cve}"}],
    }
    if cvss is not None:
        conteneur["metrics"] = [{"cvssV4_0": {"baseScore": cvss, "vectorString": "CVSS:4.0/AV:N"}}]
    return {"cveMetadata": {"cveId": cve, "assignerShortName": "bcorg", "state": "PUBLISHED",
                            "datePublished": maintenant},
            "containers": {"cna": conteneur}}


class _SessionCveList:
    """Sert la liste des commits, le détail d'un commit, et les fiches brutes."""

    def __init__(self, commits: list[dict], fichiers: dict[str, list[tuple[str, str]]],
                 fiches: dict[str, dict]):
        self.commits = commits
        self.fichiers = fichiers
        self.fiches = fiches
        self.demandes: list[str] = []

    def get(self, url, params=None, headers=None, stream=None, timeout=None):
        self.demandes.append(url)
        if url == veille.CVE_LIST_COMMITS_API:
            return _Reponse(self.commits if (params or {}).get("page", 1) == 1 else [])
        if url.startswith(veille.CVE_LIST_COMMITS_API + "/"):
            sha = url.rsplit("/", 1)[-1]
            return _Reponse({"files": [{"filename": chemin}
                                       for _, chemin in self.fichiers.get(sha, [])]})
        raise AssertionError(f"URL inattendue : {url}")


def _sha(n: int) -> str:
    return f"{n:040x}"


def _commit(n: int, parents: list[int] | None = None) -> dict:
    return {"sha": _sha(n),
            "commit": {"author": {"date": datetime.now(timezone.utc).isoformat()}},
            "parents": [{"sha": _sha(p)} for p in (parents or [n - 1])]}


def _installe(monkeypatch, *, fiches: dict[str, dict], commits=(3, 2), fichiers=None,
              etat_sha: str | None = None, max_articles: int = 60):
    monkeypatch.chdir(monkeypatch._cve_list_tmp)      # type: ignore[attr-defined]
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "ghs_test")
    monkeypatch.setattr(veille, "CVE_LIST_MAX", max_articles)
    commits = [_commit(n) for n in commits]
    if fichiers is None:
        fichiers = {c["sha"]: [(cve, f"cves/2026/103xxx/{cve}.json") for cve in fiches] for c in commits}
    session = _SessionCveList(commits, fichiers, fiches)
    monkeypatch.setattr(veille, "_get_publique",
                        lambda _s, url, **k: _Reponse(fiches[url.rsplit("/", 1)[-1][:-5]]))
    if etat_sha is not None:
        Path(veille.CVE_LIST_STATE_FILE).write_text(json.dumps(
            {"version": 1, "sha": etat_sha, "horodatage": "2027-01-02T00:00:00+00:00", "vus": []}))
    depuis = datetime.now(timezone.utc) - timedelta(hours=3)
    return session, depuis


import pytest  # noqa: E402  (placé après les aides pour la lisibilité)


@pytest.fixture(autouse=True)
def _dossier(monkeypatch, tmp_path):
    monkeypatch.setattr(monkeypatch, "_cve_list_tmp", tmp_path, raising=False)


def test_amorcage_memorise_sans_publier(monkeypatch):
    session, depuis = _installe(monkeypatch, fiches={"CVE-2026-103616": _fiche("CVE-2026-103616", 9.8)})
    articles, erreur = veille.collect_cve_list(session, depuis)
    assert (articles, erreur) == ([], None)
    etat = json.loads(Path(veille.CVE_LIST_STATE_FILE).read_text(encoding="utf-8"))
    assert etat["sha"] == _sha(3) and etat["vus"] == []


def test_nouvelle_cve_au_dessus_du_plancher(monkeypatch):
    session, depuis = _installe(monkeypatch, fiches={"CVE-2026-103616": _fiche("CVE-2026-103616", 9.8)},
                                etat_sha=_sha(1))
    articles, _ = veille.collect_cve_list(session, depuis)
    assert len(articles) == 1
    article = articles[0]
    assert article.source == veille.SOURCE_CVE_LIST
    assert article.cves == ("CVE-2026-103616",)
    assert article.link == "https://www.cve.org/CVERecord?id=CVE-2026-103616"
    assert article.cvss == 9.8


def test_cve_sans_gravite_ni_perimetre_ecartee(monkeypatch):
    session, depuis = _installe(
        monkeypatch, fiches={"CVE-2026-999999": _fiche("CVE-2026-999999", 3.1, "A widget misbehaves.")},
        etat_sha=_sha(1))
    articles, erreur = veille.collect_cve_list(session, depuis)
    assert (articles, erreur) == ([], None)
    etat = json.loads(Path(veille.CVE_LIST_STATE_FILE).read_text(encoding="utf-8"))
    assert etat["sha"] == _sha(3)


def test_mot_cle_surveille_rattrape_une_cve_faible(monkeypatch):
    """L'exemple du 2 janvier : Bouncy Castle à 4.6, sous le plancher, mais dans le périmètre."""
    fiche = _fiche("CVE-2026-103616", 4.6,
                   "In Bouncy Castle for Java before 1.87, NTRUPlusKEMExtractor discarded the "
                   "failure code of NTRU+ decapsulation.",
                   vendor="Legion of the Bouncy Castle Inc.", product="BC-JAVA")
    session, depuis = _installe(monkeypatch, fiches={"CVE-2026-103616": fiche}, etat_sha=_sha(1))
    articles, _ = veille.collect_cve_list(session, depuis)
    assert len(articles) == 1 and articles[0].cvss == 4.6


def test_cve_deja_vue_non_republiee(monkeypatch):
    session, depuis = _installe(monkeypatch, fiches={"CVE-2026-103616": _fiche("CVE-2026-103616", 9.8)},
                                etat_sha=_sha(1))
    Path(veille.CVE_LIST_STATE_FILE).write_text(json.dumps(
        {"version": 1, "sha": _sha(1), "horodatage": "2027-01-02T00:00:00+00:00",
         "vus": ["CVE-2026-103616"]}))
    articles, _ = veille.collect_cve_list(session, depuis)
    assert articles == []


def test_rien_de_neuf_ne_consomme_aucune_fiche(monkeypatch):
    session, depuis = _installe(monkeypatch, fiches={"CVE-2026-103616": _fiche("CVE-2026-103616", 9.8)},
                                commits=(3,), etat_sha=_sha(3))
    articles, erreur = veille.collect_cve_list(session, depuis)
    assert (articles, erreur) == ([], None)
    assert not [u for u in session.demandes if u.startswith(veille.CVE_LIST_COMMITS_API + "/")]


def test_panne_de_l_api_rend_une_erreur_sans_lever(monkeypatch):
    monkeypatch.chdir(monkeypatch._cve_list_tmp)

    class _Panne:
        def get(self, *a, **k):
            raise requests.ConnectionError("réseau coupé")

    articles, erreur = veille.collect_cve_list(_Panne(), datetime.now(timezone.utc) - timedelta(hours=1))
    assert articles == [] and erreur and veille.SOURCE_CVE_LIST in erreur


def test_plafond_et_reprise_au_commit_parent(monkeypatch):
    fiches = {f"CVE-2026-20000{i}": _fiche(f"CVE-2026-20000{i}", 9.5) for i in range(3)}
    fichiers = {_sha(3): [(c, f"cves/2026/120xxx/{c}.json") for c in fiches],
                _sha(2): [("CVE-2026-200009", "cves/2026/120xxx/CVE-2026-200009.json")]}
    fiches["CVE-2026-200009"] = _fiche("CVE-2026-200009", 9.5)
    session, depuis = _installe(monkeypatch, fiches=fiches, fichiers=fichiers, etat_sha=_sha(1),
                                max_articles=2)
    articles, _ = veille.collect_cve_list(session, depuis)
    assert len(articles) == 2
    etat = json.loads(Path(veille.CVE_LIST_STATE_FILE).read_text(encoding="utf-8"))
    # Tronqué : l'état recule au parent du plus ancien commit lu, pour ne rien sauter.
    assert etat["sha"] == _sha(1)


def test_declaration_de_la_source():
    assert veille.SOURCE_CVE_LIST in veille.EXTRA_SOURCE_NAMES
    assert veille.SOURCE_WEIGHTS[veille.SOURCE_CVE_LIST] == 2
    assert veille.SOURCE_LINKS[veille.SOURCE_CVE_LIST].startswith("https://www.cve.org/")
    assert veille.SOURCE_CVE_LIST in [nom for nom, _ in veille.COLLECTEURS]


def test_echec_de_lecture_ne_saute_pas_la_cve(monkeypatch):
    """Une panne sur un commit ne doit pas faire avancer l'état au-delà : elle se rejoue."""
    fiches = {"CVE-2026-103616": _fiche("CVE-2026-103616", 9.8), "CVE-2026-163818": _fiche("CVE-2026-163818", 9.5)}
    session, depuis = _installe(monkeypatch, fiches=fiches, commits=(3, 2), etat_sha=_sha(1))
    # Le détail du commit 2 échoue (panne réseau), le 3 passe.
    detail_ok = session.get

    def get(url, params=None, headers=None, stream=None, timeout=None):
        if url == f"{veille.CVE_LIST_COMMITS_API}/{_sha(2)}":
            raise requests.ConnectionError("panne passagère")
        return detail_ok(url, params=params, headers=headers, stream=stream, timeout=timeout)

    monkeypatch.setattr(session, "get", get)
    veille.collect_cve_list(session, depuis)
    etat = json.loads(Path(veille.CVE_LIST_STATE_FILE).read_text(encoding="utf-8"))
    # On reprend au parent du commit en échec (ici 1), pas à la tête (3).
    assert etat["sha"] == _sha(1)
