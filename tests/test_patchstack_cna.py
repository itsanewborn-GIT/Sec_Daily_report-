"""CNA Patchstack : attribution sans clé d'API, à partir des pages de l'API Advisory.

Patchstack n'offre ni flux ni API gratuite (mesure du 2 janvier 2027 : `latest` répond 401
sans PSKey). Ses avis sont donc reconnus indirectement : ils sont repris par GitHub Advisory
et citent `patchstack.com/database`. L'attribution n'est retenue que si l'API CVE confirme
`assignerShortName == "Patchstack"` ; une panne de cette vérification laisse l'avis à
GitHub Advisory, qui le livre avec le même lien — rien n'est perdu.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import veille


class _Reponse:
    """Réponse minimale : ce que `lire_borne` et `_verifier` demandent."""

    headers: dict[str, str] = {}

    def __init__(self, corps: bytes, code: int = 200):
        self.status_code = code
        self._corps = corps

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._corps

    def close(self):
        return None


def _avis(cve: str = "CVE-2026-162597", *, patchstack: bool = True,
          ghsa: str = "GHSA-368m-f595-832j", resume: str = "Allocation of Resources issue") -> dict:
    # L'API Advisory rend des URL nues ; l'objet {"url": …} est la forme GraphQL.
    references = [f"https://github.com/advisories/{ghsa}"]
    if patchstack:
        references.append("https://patchstack.com/database/vulnerability/tutor/wordpress-tutor")
    return {
        "ghsa_id": ghsa,
        "cve_id": cve,
        "html_url": f"https://github.com/advisories/{ghsa}",
        "published_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "summary": resume,
        "description": "A WordPress plugin accepts unlimited requests.",
        "severity": "high",
        "cvss": {"score": 7.5},
        "references": references,
    }


class _SessionAdvisory:
    """Sert une page d'avis et compte les appels réellement faits."""

    def __init__(self, avis: list[dict]):
        self.avis = avis
        self.appels: list[dict] = []

    def get(self, url, params=None, timeout=None, headers=None, stream=None):
        self.appels.append(dict(params or {}))
        # La pagination s'arrête dès qu'une page revient incomplète.
        return _Reponse(json.dumps(self.avis if len(self.appels) == 1 else []).encode())


def _cna(monkeypatch, assigner: str | None) -> list[str]:
    """Branche l'API CVE ; renvoie la liste des CVE interrogées."""
    vus: list[str] = []

    def get_public(session, url, **options):
        del session, options
        cve = url.rsplit("/", 1)[-1]
        vus.append(cve)
        if assigner is None:
            return _Reponse(b"{}", code=503)
        corps = {"cveMetadata": {"cveId": cve, "assignerShortName": assigner, "state": "PUBLISHED"}}
        return _Reponse(json.dumps(corps).encode())

    monkeypatch.setattr(veille, "_get_publique", get_public)
    return vus


@pytest.fixture(autouse=True)
def _isole(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(veille, "_GHSA_MEMO", {})
    monkeypatch.setattr(veille, "GITHUB_TOKEN", "ghs_test")
    monkeypatch.setattr(veille, "PATCHSTACK_CNA_MAX", 20)


def _collecte(session, jours: int = 1):
    depuis = datetime.now(timezone.utc) - timedelta(days=jours)
    return veille.collect_patchstack_cna(session, depuis)


def test_references_en_objets_lues_comme_les_url_nues(monkeypatch):
    """Les deux formes de `references` doivent declencher la meme attribution."""
    _cna(monkeypatch, "Patchstack")
    avis = _avis()
    avis["references"] = [{"url": "https://patchstack.com/database/vulnerability/x/"}]
    articles, _ = _collecte(_SessionAdvisory([avis]))
    assert len(articles) == 1


def test_avis_cite_par_patchstack_et_cna_confirmee(monkeypatch):
    _cna(monkeypatch, "Patchstack")
    articles, erreur = _collecte(_SessionAdvisory([_avis()]))
    assert erreur is None
    assert len(articles) == 1
    article = articles[0]
    assert article.source == veille.SOURCE_PATCHSTACK
    assert "CVE-2026-162597" in article.cves
    assert article.link == "https://github.com/advisories/GHSA-368m-f595-832j"


def test_avis_sans_reference_patchstack_ignore(monkeypatch):
    vus = _cna(monkeypatch, "Patchstack")
    articles, erreur = _collecte(_SessionAdvisory([_avis(patchstack=False)]))
    assert (articles, erreur) == ([], None)
    assert vus == []            # aucune vérification inutile pour un avis hors sujet


def test_cna_different_laisse_l_avis_a_github_advisory(monkeypatch):
    _cna(monkeypatch, "Wordfence")
    articles, _ = _collecte(_SessionAdvisory([_avis()]))
    assert articles == []
    cache = json.loads(Path(veille.PATCHSTACK_CACHE_FILE).read_text(encoding="utf-8"))
    assert cache["cna"] == {"CVE-2026-162597": False}


def test_panne_de_l_api_cve_ne_perd_rien(monkeypatch):
    _cna(monkeypatch, None)      # 503 : vérification impossible
    articles, _ = _collecte(_SessionAdvisory([_avis()]))
    assert articles == []        # l'avis reste chez GitHub Advisory, qui le livre


def test_verification_memorisee_entre_deux_passages(monkeypatch):
    vus = _cna(monkeypatch, "Patchstack")
    assert len(_collecte(_SessionAdvisory([_avis()]))[0]) == 1
    monkeypatch.setattr(veille, "_GHSA_MEMO", {})
    assert len(_collecte(_SessionAdvisory([_avis()]))[0]) == 1
    assert vus == ["CVE-2026-162597"]        # une seule interrogation de l'API CVE


def test_plafond_de_verifications_par_passage(monkeypatch):
    monkeypatch.setattr(veille, "PATCHSTACK_CNA_MAX", 0)
    vus = _cna(monkeypatch, "Patchstack")
    articles, _ = _collecte(_SessionAdvisory([_avis()]))
    assert articles == [] and vus == []


def test_avis_sans_cve_ecarte(monkeypatch):
    _cna(monkeypatch, "Patchstack")
    articles, _ = _collecte(_SessionAdvisory([_avis(cve="")]))
    assert articles == []


def test_les_deux_sources_partagent_les_memes_pages(monkeypatch):
    """Aucune requête en plus : la CNA Patchstack relit les pages déjà lues."""
    _cna(monkeypatch, "Patchstack")
    session = _SessionAdvisory([_avis()])
    depuis = datetime.now(timezone.utc) - timedelta(days=1)
    veille.collect_github_advisories(session, depuis)
    appels_ghsa = len(session.appels)
    veille.collect_patchstack_cna(session, depuis)
    assert len(session.appels) == appels_ghsa


def test_declaration_de_la_source():
    assert veille.SOURCE_PATCHSTACK in veille.EXTRA_SOURCE_NAMES
    assert veille.SOURCE_WEIGHTS[veille.SOURCE_PATCHSTACK] == 3
    assert veille.SOURCE_LINKS[veille.SOURCE_PATCHSTACK] == "https://patchstack.com/database/"
    noms = [nom for nom, _ in veille.COLLECTEURS]
    # Avant GitHub Advisory : à lien identique, `group_articles` garde le premier arrivé,
    # donc l'avis Patchstack devient le représentant et sa copie GHSA le corrobore.
    assert noms.index(veille.SOURCE_PATCHSTACK) < noms.index(veille.SOURCE_GITHUB)


def test_le_representant_du_lien_est_l_avis_patchstack(monkeypatch):
    """Même lien dans les deux sources : le groupe garde l'avis Patchstack, pas la copie GHSA."""
    _cna(monkeypatch, "Patchstack")
    depuis = datetime.now(timezone.utc) - timedelta(days=1)
    session = _SessionAdvisory([_avis()])
    patchstack, _ = veille.collect_patchstack_cna(session, depuis)
    github, _ = veille.collect_github_advisories(session, depuis)
    assert patchstack and github
    groupes, _ = veille.group_articles([(patchstack, None), (github, None)])
    affichees = [a for articles in groupes.values() for a in articles]
    assert len(affichees) == 1
    assert affichees[0].source == veille.SOURCE_PATCHSTACK


def test_un_seul_article_meme_si_la_page_revient_deux_fois(monkeypatch):
    """La pagination peut rendre deux fois le meme avis : le lien le déduplique."""
    _cna(monkeypatch, "Patchstack")
    avis = _avis()
    articles, _ = _collecte(_SessionAdvisory([avis, dict(avis)]))
    assert len(articles) == 1
