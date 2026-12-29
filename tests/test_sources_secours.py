"""Un flux principal bloqué peut basculer sur un second flux officiel du même éditeur."""
from __future__ import annotations

from datetime import datetime, timezone

import requests

import veille


RSS_SECOURS = b"""<?xml version="1.0"?>
<rss version="2.0"><channel><title>Blog officiel</title><link>https://exemple.test/</link>
<description>Flux de secours du meme editeur</description>
<item><title>Fuite de demonstration</title><link>https://exemple.test/blog/article</link>
<pubDate>Mon, 21 Dec 2026 22:55:00 +0000</pubDate>
<description>Resume de demonstration.</description></item></channel></rss>"""


class _Reponse:
    headers = {}

    def __init__(self, url, *, status=200, contenu=b""):
        self.url = url
        self.status_code = status
        self._contenu = contenu

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} Client Error", response=self)

    def iter_content(self, chunk_size=1):
        del chunk_size
        return iter([self._contenu])

    def close(self):
        return None


def test_le_flux_officiel_de_secours_est_essaye_si_le_principal_renvoie_403():
    class Session:
        def __init__(self):
            self.urls = []

        def get(self, url, **options):
            del options
            self.urls.append(url)
            if url == "https://exemple.test/principal.xml":
                return _Reponse(url, status=403)
            return _Reponse(url, contenu=RSS_SECOURS)

    session = Session()
    source = {
        "name": "Exemple avec secours", "category": veille.DARKWEB,
        "url": "https://exemple.test/principal.xml",
        "url_secours": "https://exemple.test/blog/feed.xml",
    }
    veille.SOURCE_MOVED.pop(source["name"], None)

    articles, erreur = veille.collect_rss(
        session, source, datetime(2026, 12, 21, tzinfo=timezone.utc), set())

    assert erreur is None
    assert [a.title for a in articles] == ["Fuite de demonstration"]
    assert articles[0].link == "https://exemple.test/blog/article"
    assert "https://exemple.test/principal.xml" in session.urls
    assert "https://exemple.test/blog/feed.xml" in session.urls
    assert session.urls.index("https://exemple.test/principal.xml") < session.urls.index(
        "https://exemple.test/blog/feed.xml")
    # Le repli n'est pas un déménagement du flux principal.
    assert source["name"] not in veille.SOURCE_MOVED


def test_si_le_secours_echoue_aussi_l_erreur_reste_visible():
    class Session:
        def __init__(self):
            self.urls = []

        def get(self, url, **options):
            del options
            self.urls.append(url)
            return _Reponse(url, status=403 if url == "https://exemple.test/principal.xml" else 503)

    session = Session()
    source = {
        "name": "Exemple avec secours", "category": veille.DARKWEB,
        "url": "https://exemple.test/principal.xml",
        "url_secours": "https://exemple.test/blog/feed.xml",
    }
    articles, erreur = veille.collect_rss(
        session, source, datetime(2026, 12, 21, tzinfo=timezone.utc), set())

    assert articles == []
    assert erreur and "Exemple avec secours" in erreur
    assert "principal" in erreur and "403" in erreur
    assert "secours" in erreur and "503" in erreur
    assert "https://exemple.test/blog/feed.xml" in session.urls


def test_un_principal_200_html_illisible_declenche_aussi_le_secours():
    class Session:
        def __init__(self):
            self.urls = []

        def get(self, url, **options):
            del options
            self.urls.append(url)
            if url == "https://exemple.test/principal.xml":
                return _Reponse(url, contenu=b"<html>Just a moment...</html>")
            return _Reponse(url, contenu=RSS_SECOURS)

    session = Session()
    source = {
        "name": "Exemple avec secours", "category": veille.DARKWEB,
        "url": "https://exemple.test/principal.xml",
        "url_secours": "https://exemple.test/blog/feed.xml",
    }

    articles, erreur = veille.collect_rss(
        session, source, datetime(2026, 12, 21, tzinfo=timezone.utc), set())

    assert erreur is None and [a.title for a in articles] == ["Fuite de demonstration"]
    assert "https://exemple.test/blog/feed.xml" in session.urls


def test_les_liens_relatifs_du_secours_suivent_l_url_qui_a_servi():
    flux = RSS_SECOURS.replace(
        b"https://exemple.test/blog/article", b"article.html")

    class Session:
        def get(self, url, **options):
            del options
            if url == "https://exemple.test/principal.xml":
                return _Reponse(url, status=403)
            return _Reponse(url, contenu=flux)

    source = {
        "name": "Exemple avec secours", "category": veille.DARKWEB,
        "url": "https://exemple.test/principal.xml",
        "url_secours": "https://exemple.test/blog/feed.xml",
    }

    articles, erreur = veille.collect_rss(
        Session(), source, datetime(2026, 12, 21, tzinfo=timezone.utc), set())

    assert erreur is None
    assert articles[0].link == "https://exemple.test/blog/article.html"
