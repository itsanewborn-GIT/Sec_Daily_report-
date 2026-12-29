"""Parseurs adverses : XML, compression et JSON ne doivent ni fuir ni exploser."""
from __future__ import annotations

import gzip
import io
import socket
import urllib.request
from datetime import datetime, timezone

import feedparser
import pytest
import requests
from urllib3.response import HTTPResponse

import veille


def _reponse_compressee(brut: bytes, encodage: str) -> requests.Response:
    reponse = requests.Response()
    reponse.status_code = 200
    reponse.headers = {
        "Content-Encoding": encodage,
        "Content-Length": str(len(brut)),
    }
    reponse.raw = HTTPResponse(
        body=io.BytesIO(brut),
        headers=reponse.headers,
        status=200,
        preload_content=False,
        decode_content=False,
    )
    return reponse


def _xml_interne() -> bytes:
    return (
        b'<?xml version="1.0"?><rss version="2.0"><channel><item>'
        b'<title>titre</title><link>https://example.test/article</link>'
        b"<pubDate>Mon, 21 Dec 2026 08:00:00 GMT</pubDate>"
        b"</item></channel></rss>"
    )


def test_un_doctype_externe_ne_lit_ni_n_ouvre_de_connexion(monkeypatch):
    appels = []

    def refuser(*args, **kwargs):
        del kwargs
        appels.append(args)
        raise OSError("aucune requête secondaire permise")

    monkeypatch.setattr(socket, "create_connection", refuser)
    monkeypatch.setattr(urllib.request, "urlopen", refuser)
    xml = (
        b'<?xml version="1.0"?>'
        b'<!DOCTYPE rss [<!ENTITY xxe SYSTEM "http://exemple.invalid/secret.dtd">]>'
        b'<rss version="2.0"><channel><item><title>&xxe;</title>'
        b"<link>https://example.test/article</link></item></channel></rss>"
    )

    resultat = feedparser.parse(xml)

    titres = " ".join(str(e.get("title", "")) for e in resultat.entries)
    assert "secret.dtd" not in titres
    assert appels == []


def test_des_entites_imbriquees_ne_debordent_pas_le_parseur():
    profondeur = 7
    declarations = ['<!ENTITY e0 "A">']
    declarations += [
        f'<!ENTITY e{i} "' + f"&e{i - 1};" * 10 + '">'
        for i in range(1, profondeur + 1)
    ]
    xml = (
        '<?xml version="1.0"?><!DOCTYPE rss ['
        + "".join(declarations)
        + f']><rss version="2.0"><channel><item><title>&e{profondeur};</title>'
        "<link>https://example.test/article</link></item></channel></rss>"
    ).encode("utf-8")

    resultat = feedparser.parse(xml)

    titre = str(resultat.entries[0].get("title", "")) if resultat.entries else ""
    assert len(titre) < 1_000
    assert resultat.bozo == 1
    assert "amplification" in str(resultat.bozo_exception).lower()


def test_une_reference_numerique_enorme_est_une_erreur_de_source_sans_repli(monkeypatch):
    xml = (
        b'<?xml version="1.0"?><rss version="2.0"><channel><item>'
        b"<title>&#999999999;</title><link>https://example.test/article</link>"
        b"</item></channel></rss>"
    )
    appels = []

    def faux_fetch(session, url, reader_only=False, plafond=None):
        del session
        appels.append((url, reader_only, plafond))
        return veille.CorpsLu(url, xml)

    monkeypatch.setattr(veille, "fetch_feed", faux_fetch)
    articles, erreur = veille.collect_rss(
        object(),
        {"name": "Flux hostile", "url": "https://example.test/feed",
         "category": veille.ALERTS},
        datetime.now(timezone.utc),
        set(),
    )

    assert articles == []
    assert erreur and "unreadable feed (ValueError)" in erreur
    assert len(appels) == 1, "aucune seconde requête ne doit partir sur ce XML"


def test_un_xml_tronque_est_signale_par_le_parseur():
    xml = b'<?xml version="1.0"?><rss version="2.0"><channel><item><title>tronque'

    resultat = feedparser.parse(xml)

    assert resultat.bozo == 1
    assert resultat.entries
    assert resultat.entries[0].get("title") is None


def test_un_gzip_surdimensionne_est_refuse_au_dela_du_plafond_decompresse():
    brut = gzip.compress(b"A" * 200_000)
    reponse = _reponse_compressee(brut, "gzip")

    assert len(brut) < 1_000, "le corps compressé passe sous le plafond"
    with pytest.raises(ValueError, match="trop volumineuse"):
        veille.lire_borne(reponse, plafond=10_000)


@pytest.mark.parametrize("encodage,module", [("br", "brotli"), ("zstd", "zstandard")])
def test_un_codec_compresse_optionnel_surdimensionne_reste_borne(encodage, module):
    codec = pytest.importorskip(module)
    if encodage not in HTTPResponse.CONTENT_DECODERS:
        pytest.skip(f"urllib3 de ce poste ne décode pas {encodage} sans son codec")
    if encodage == "br":
        brut = codec.compress(b"A" * 200_000)
    else:
        brut = codec.ZstdCompressor().compress(b"A" * 200_000)
    reponse = _reponse_compressee(brut, encodage)

    assert len(brut) < 1_000
    with pytest.raises(ValueError, match="trop volumineuse"):
        veille.lire_borne(reponse, plafond=10_000)


class _ReponseJsonBrut:
    def __init__(self, brut: bytes):
        self._brut = brut
        self.status_code = 200
        self.headers = {}

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._brut

    def close(self):
        return None


def test_un_json_profond_est_refuse_par_le_decodeur_sans_echapper_au_run(monkeypatch):
    # Python 3.12 s'arrête autour de 1 000 niveaux, Python 3.14 seulement vers 100 000 :
    # la profondeur choisie prouve la même frontière sur les deux versions suivies.
    profondeur = 100_000
    brut = ("[" * profondeur + "]" * profondeur).encode("utf-8")

    with pytest.raises((RecursionError, ValueError)):
        veille._json_borne(_ReponseJsonBrut(brut))

    # La frontière de collecte traduit déjà toute exception en erreur de source.
    def collecteur(session, since, seen):
        del session, since, seen
        veille._json_borne(_ReponseJsonBrut(brut))
        return [], None

    monkeypatch.setattr(veille, "COLLECTEURS", (("JSON profond", collecteur),))
    resultats = veille.collecter_apis(object(), datetime.now(timezone.utc), set())
    assert resultats[0][0] == []
    assert resultats[0][1] == "JSON profond: unexpected error (RecursionError)"
