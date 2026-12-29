"""CIRCL nourrit le shadow (operateur, PoC) ; le score reel ne bouge jamais."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import veille


class _Reponse:
    def __init__(self, contenu: dict):
        self._contenu = json.dumps(contenu).encode()
        self.status_code = 200
        self.headers: dict = {}

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size: int = 0):
        yield self._contenu

    def close(self):
        pass


class _Session:
    def __init__(self, par_type: dict[str, list[dict]]):
        self.par_type = par_type

    def get(self, url: str, **options):
        return _Reponse({"data": self.par_type.get(options["params"]["type"], [])})


def _sighting(cve: str, date: str, source: str) -> dict:
    return {"vulnerability": cve, "creation_timestamp": date, "source": source}


def _article(cve: str = "CVE-2026-10", score: int = 5) -> veille.Article:
    return veille.Article(
        source="Exemple", title=cve, link=f"https://example.test/{cve}",
        date=datetime(2026, 12, 25, tzinfo=timezone.utc),
        cves=(cve,), score=score)


def test_fetch_marque_une_exploitation_operateur_et_pas_un_billet_social():
    session = _Session({
        "exploited": [
            _sighting("CVE-2026-10", "2026-12-20T10:00:00+00:00",
                      "The Shadowserver (honeypot/exploited-vulnerabilities) - (2026-12-20)"),
            _sighting("CVE-2026-11", "2026-12-20T10:00:00+00:00", "https://t.me/poxek/1"),
            _sighting("CVE-2026-12", "2026-12-20T10:00:00+00:00",
                      "https://vulnerability.circl.lu/known-exploited-vulnerabilities-catalog/x"),
        ],
        "published-proof-of-concept": [],
    })

    stats = veille.fetch_circl_sightings(session, jours=7)

    assert "CVE-2026-10" in stats.exploitation_confirmee
    assert "CVE-2026-12" in stats.exploitation_confirmee
    assert "CVE-2026-11" not in stats.exploitation_confirmee
    assert stats["CVE-2026-10"] == (1, 0, "2026-12-20")


def test_un_operateur_confirme_le_shadow_sans_toucher_au_score_reel():
    article = _article()
    stats = veille.CirclStats()
    stats["CVE-2026-10"] = (1, 0, "2026-12-20")
    stats.exploitation_confirmee.add("CVE-2026-10")

    veille.enrich_with_circl({"g": [article]}, stats)
    score_shadow, detail = veille.evaluer_score_fantome(article)

    assert article.circl_exploitation_confirmee is True
    assert article.circl_poc is False
    assert detail["exploitation"] == 6 and score_shadow == 6
    assert article.score == 5


def test_un_billet_social_ne_confirme_pas_mais_un_poc_donne_le_niveau_poc():
    article = _article()
    stats = veille.CirclStats()
    stats["CVE-2026-10"] = (1, 0, "2026-12-20")
    veille.enrich_with_circl({"g": [article]}, stats)

    assert article.circl_exploitation_confirmee is False
    assert "exploitation" not in veille.evaluer_score_fantome(article)[1]

    poc = _article("CVE-2026-20")
    veille.enrich_with_circl({"g": [poc]}, {"CVE-2026-20": (0, 1, "2026-12-20")})
    assert poc.circl_poc is True and poc.score == 5
    assert veille.evaluer_score_fantome(poc)[1]["exploitation"] == 2


def test_les_exploitations_confirmees_comptent_dans_l_egalite():
    avec = veille.CirclStats()
    sans = veille.CirclStats()
    avec.exploitation_confirmee.add("CVE-2026-10")
    assert avec != sans
    assert avec != {}
    identique = veille.CirclStats()
    assert identique == sans
    assert sans == {}


def test_la_comparaison_mixte_est_symetrique():
    avec = veille.CirclStats()
    avec.exploitation_confirmee.add("CVE-2026-10")
    assert {} != avec


def test_le_contenu_du_mapping_compte_dans_l_egalite():
    premier = veille.CirclStats()
    second = veille.CirclStats()
    premier["CVE-2026-20"] = (1, 0, "2026-12-20")
    assert premier != second
    copie = veille.CirclStats()
    copie["CVE-2026-20"] = (1, 0, "2026-12-20")
    assert premier == copie


def test_deux_circlstats_de_meme_etat_sont_egaux():
    premier = veille.CirclStats()
    second = veille.CirclStats()
    premier["CVE-2026-20"] = (1, 0, "2026-12-20")
    second["CVE-2026-20"] = (1, 0, "2026-12-20")
    premier.exploitation_confirmee.add("CVE-2026-20")
    second.exploitation_confirmee.add("CVE-2026-20")
    assert premier == second
