"""Sources secondaires gratuites : revendications Ransomfeed et ThreatCluster, poids prudent."""
from __future__ import annotations

import json
from email.utils import format_datetime
from datetime import datetime, timedelta, timezone

import veille


class _Reponse:
    status_code = 200
    headers: dict[str, str] = {}

    def __init__(self, donnees):
        self._donnees = donnees

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._donnees

    def close(self):
        return None


def _session(donnees):
    class Session:
        def get(self, *args, **kwargs):
            del args, kwargs
            return _Reponse(donnees)
    return Session()


def test_ransomfeed_est_une_source_api_gratuite_de_poids_prudent():
    assert veille.SOURCE_RANSOMFEED in veille.EXTRA_SOURCE_NAMES
    assert veille.SOURCE_RANSOMFEED in {nom for nom, _ in veille.COLLECTEURS}
    assert veille.SOURCE_WEIGHTS[veille.SOURCE_RANSOMFEED] == 1
    assert veille.SOURCE_LINKS[veille.SOURCE_RANSOMFEED] == "https://ransomfeed.it/"
    assert veille.RANSOMFEED_URL.startswith("https://api.ransomfeed.it/")


def test_threatcluster_est_un_flux_darkweb_de_poids_prudent():
    source = next(s for s in veille.RSS_SOURCES if s["name"] == veille.SOURCE_THREATCLUSTER)
    assert source["url"] == "https://threatcluster.io/dark-web/feed.xml"
    assert source["category"] == veille.DARKWEB
    assert not source.get("disabled")
    assert source.get("unverified_claim") is True
    assert veille.SOURCE_WEIGHTS[veille.SOURCE_THREATCLUSTER] == 1
    assert veille.SOURCE_LINKS[veille.SOURCE_THREATCLUSTER] == "https://threatcluster.io/"


def test_collect_ransomfeed_garde_les_revendications_recentes_et_ecarte_le_reste():
    maintenant = datetime.now(timezone.utc)
    recent = (maintenant - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    ancien = (maintenant - timedelta(days=5)).strftime("%Y-%m-%d %H:%M:%S")
    donnees = [
        {"id": 40995, "date": recent, "victim": "Exemple Société", "gang": "exemplegroup",
         "country": "France", "work_sector": "Manufacturing",
         "website": "https://example.test", "description": "<script>x</script>"},
        {"id": 1, "date": ancien, "victim": "Ancienne", "gang": "old"},
        {"id": 2, "date": "date invalide", "victim": "Date invalide", "gang": "g"},
        {"id": 3, "date": recent, "victim": "", "gang": "sans-victime"},
        {"id": 4, "date": recent, "victim": ["pas", "un", "texte"], "gang": "g"},
        {"id": 5, "date": "9999-12-31T23:59:59Z", "victim": "Date extrême", "gang": "g"},
        "pas un objet",
    ]
    articles, erreur = veille.collect_ransomfeed(
        _session(json.dumps(donnees).encode("utf-8")),
        maintenant - timedelta(hours=8), set())

    assert erreur is None and len(articles) == 1
    article = articles[0]
    assert article.source == veille.SOURCE_RANSOMFEED
    assert article.category == veille.DARKWEB
    assert article.title == "Exemple Société — claimed by exemplegroup"
    assert "unverified" in article.detail.lower()
    assert article.link == "https://ransomfeed.it/#claim-40995"
    assert article.score == 1 and article.severity != "critical"
    assert article.signaux_texte == {} and article.stack == () and article.cves == ()
    assert "<script>" not in article.detail


def test_collect_ransomfeed_respecte_le_marqueur_deja_vu_et_le_format():
    maintenant = datetime.now(timezone.utc)
    recent = (maintenant - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    donnees = [{"id": 42, "date": recent, "victim": "Déjà vue", "gang": "g"}]
    lien = "https://ransomfeed.it/#claim-42"
    articles, erreur = veille.collect_ransomfeed(
        _session(json.dumps(donnees).encode("utf-8")),
        maintenant - timedelta(hours=8), {lien})
    assert erreur is None and articles == []

    articles, erreur = veille.collect_ransomfeed(
        _session(b'{"pas":"une liste"}'), maintenant - timedelta(hours=8), set())
    assert articles == [] and erreur == f"{veille.SOURCE_RANSOMFEED}: format inattendu"


def test_collect_rss_marque_threatcluster_non_verifie_et_ne_score_pas_son_texte(monkeypatch):
    maintenant = datetime.now(timezone.utc)
    xml = f"""<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel>
<title>ThreatCluster — Dark Web Victims Feed</title>
<item><title>Box — claimed by evilgroup</title>
<link>https://threatcluster.io/dark-web/victim/Box</link>
<pubDate>{format_datetime(maintenant - timedelta(hours=1))}</pubDate>
<description>FR · Box · Ransomware attack · critical · CVE-2026-999999</description></item>
</channel></rss>"""
    monkeypatch.setattr(veille, "fetch_feed", lambda *a, **k: veille.CorpsLu(
        "https://threatcluster.io/dark-web/feed.xml", xml.encode("utf-8")))
    source = next(s for s in veille.RSS_SOURCES if s["name"] == veille.SOURCE_THREATCLUSTER)
    articles, erreur = veille.collect_rss(
        object(), source, maintenant - timedelta(hours=8), set())
    assert erreur is None and len(articles) == 1
    article = articles[0]
    assert article.source == veille.SOURCE_THREATCLUSTER
    assert article.score == 1
    assert article.stack == () and article.cves == () and article.signaux_texte == {}
    assert article.detail == "ThreatCluster claim — unverified."


def test_une_revendication_ne_declenche_jamais_une_alerte_seule():
    maintenant = datetime.now(timezone.utc)
    articles = [
        veille.Article(
            source=source, title="Box zero-day critical ransomware", link=f"https://example.test/{i}",
            date=maintenant, category=veille.DARKWEB, score=99, stack=("Box",),
            cves=("CVE-2026-999999",), detail="claim — unverified.",
        )
        for i, source in enumerate(sorted(veille.SOURCES_REVENDICATION_SEULES))
    ]
    groups = {a.source: [a] for a in articles}
    assert veille.preselect(groups, set()) == {}
    assert veille.choose_alerts(groups, set()) == []
    assert veille.choose_alerts(veille.preselect(groups, set()), set()) == []
