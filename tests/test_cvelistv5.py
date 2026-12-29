"""CVEListV5 : enrichissement optionnel des descriptions CNA, jamais une source."""
import hashlib
import io
import json
import logging
import struct
import tracemalloc
import zipfile
from datetime import datetime, timezone

import pytest

import veille


def _article(detail="", source="Example"):
    return veille.Article(
        source=source, title="CVE-2026-12345 example", link=f"https://example.test/{source}",
        date=datetime(2026, 12, 25, tzinfo=timezone.utc), detail=detail,
        cves=("CVE-2026-12345",), score=7,
    )


def test_cvelistv5_remplit_seulement_une_description_absente_sans_toucher_au_score():
    premier = _article()
    second = _article(source="Deuxieme")
    pleine = _article("Description deja presente", source="Troisieme")
    groupes = {"Example": [premier, pleine], "Deuxieme": [second]}
    scores = {id(a): a.score for items in groupes.values() for a in items}

    assert veille.enrich_with_cvelistv5(groupes, {"CVE-2026-12345": "Description CNA"}) == 2
    assert premier.detail == second.detail == "Description CNA"
    assert pleine.detail == "Description deja presente"
    assert {id(a): a.score for items in groupes.values() for a in items} == scores
    assert premier.source == "Example" and len(groupes["Example"]) == 2


def test_cvelistv5_n_enrichit_pas_une_cve_isolee():
    seul = _article()

    assert veille.enrich_with_cvelistv5({"Example": [seul]}, {"CVE-2026-12345": "Description CNA"}) == 0
    assert seul.detail == "" and seul.score == 7


def test_cvelistv5_ne_compte_qu_une_source_meme_avec_plusieurs_articles():
    un, deux = _article(), _article()

    assert veille.enrich_with_cvelistv5({"Example": [un, deux]}, {"CVE-2026-12345": "Description CNA"}) == 0
    assert un.detail == deux.detail == ""


def test_cvelistv5_desactive_par_defaut_ne_fait_aucun_appel(monkeypatch):
    monkeypatch.setattr(veille, "CVE_LIST_V5_ENABLED", False)
    monkeypatch.setattr(veille, "fetch_cvelistv5_delta", lambda session: (_ for _ in ()).throw(
        AssertionError("ne doit pas etre appele")))

    assert veille._enrichir_cvelistv5_si_actif(object(), {"Example": [_article()]}) == 0


def test_cvelistv5_compte_les_sources_avant_le_regroupement():
    """Une source repliee dans also_covered reste une source corroborante."""
    premier = _article(source="Example")
    second = _article(source="Deuxieme")
    groupes, _ = veille.group_articles([([premier, second], None)])

    assert list(groupes) == ["Example"]
    assert any(source == "Deuxieme" for source, _ in groupes["Example"][0].also_covered)

    cve_sources: dict[str, set[str]] = {}
    for article in (premier, second):
        for cve in article.cves:
            cve_sources.setdefault(cve, set()).add(article.source)

    assert veille.enrich_with_cvelistv5(
        groupes, {"CVE-2026-12345": "Description CNA"}, cve_sources) == 1
    assert groupes["Example"][0].detail == "Description CNA"


class _ReponseVide:
    status_code = 200

    def close(self):
        pass


def _release_pour(archive: bytes) -> dict:
    return {"tag_name": "cve_2026-12-25_1400Z", "assets": [{
        "name": "2026-12-25_delta_CVEs_at_1400Z.zip",
        "digest": "sha256:" + hashlib.sha256(archive).hexdigest(),
        "browser_download_url": (
            "https://github.com/CVEProject/cvelistV5/releases/download/"
            "cve_2026-12-25_1400Z/2026-12-25_delta_CVEs_at_1400Z.zip"),
    }]}


def _preparer_delta(monkeypatch, tmp_path, archive: bytes) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(veille, "_get_publique", lambda *a, **k: _ReponseVide())
    monkeypatch.setattr(veille, "_json_borne", lambda reponse: _release_pour(archive))
    monkeypatch.setattr(veille, "_lire_borne_ferme", lambda reponse, plafond: archive)


def test_cvelistv5_refuse_une_taille_zip_falsifiee(monkeypatch, tmp_path):
    """Le repertoire central annonce 16 octets, le flux en decompresse un megaoctet."""
    monkeypatch.setattr(veille, "CVE_LIST_V5_MAX_JSON", 64 * 1024)
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w", compression=zipfile.ZIP_DEFLATED) as paquet:
        paquet.writestr("deltaCves/CVE-2026-12345.json", b"x" * (4 * 1024 * 1024))
    brut = bytearray(tampon.getvalue())
    pos = brut.rfind(b"PK\x01\x02")
    struct.pack_into("<I", brut, pos + 24, 16)     # taille annoncee : 16 octets
    archive = bytes(brut)
    _preparer_delta(monkeypatch, tmp_path, archive)

    tracemalloc.start()
    try:
        with pytest.raises((ValueError, zipfile.BadZipFile)) as excinfo:
            veille.fetch_cvelistv5_delta(object())
        _, pic = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert isinstance(excinfo.value, zipfile.BadZipFile) or "trop volumineuse" in str(
        excinfo.value)
    assert pic < 1024 * 1024, f"pic memoire de {pic} octets malgre le plafond"


def test_cvelistv5_refuse_une_compression_zip_non_bornee(monkeypatch, tmp_path):
    for compression in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
        tampon = io.BytesIO()
        with zipfile.ZipFile(tampon, "w", compression=compression) as paquet:
            paquet.writestr("deltaCves/CVE-2026-12345.json",
                            json.dumps({"cveMetadata": {"state": "PUBLISHED"}}))
        _preparer_delta(monkeypatch, tmp_path, tampon.getvalue())

        with pytest.raises(ValueError, match="compression"):
            veille.fetch_cvelistv5_delta(object())


def test_cvelistv5_cache_illisible_est_journalise_et_recalcule(monkeypatch, tmp_path, caplog):
    monkeypatch.chdir(tmp_path)
    (tmp_path / veille.CVE_LIST_V5_CACHE_FILE).write_text("{", encoding="utf-8")
    monkeypatch.setattr(veille, "_get_publique", lambda *a, **k: _ReponseVide())
    monkeypatch.setattr(veille, "_json_borne", lambda reponse: {
        "tag_name": "cve_2026-12-25_1400Z", "assets": []})
    with caplog.at_level(logging.DEBUG, logger="noursecbot"):
        with pytest.raises(ValueError, match="delta absent"):
            veille.fetch_cvelistv5_delta(object())
    assert "cache illisible" in caplog.text
