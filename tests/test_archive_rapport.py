"""Archive du rapport envoyé : ce que la page sociale du jour relit.

Trois fichiers par jour, un contrat avec le dépôt `SecDailyBrief-social` : `AAAA-MM-JJ.html`,
`.txt` et `.partage.json`. Les tests vérifient l'écriture, la purge et le fait qu'un nom qui
n'est pas une date n'est jamais touché.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

import veille


@pytest.fixture()
def archive(tmp_path, monkeypatch):
    dossier = tmp_path / "archive"
    monkeypatch.setattr(veille, "ARCHIVE_DIR", str(dossier))
    monkeypatch.setattr(veille, "ARCHIVE_JOURS", 30)
    return dossier


def jour_relatif(jours: int) -> str:
    return (datetime.now(timezone.utc).date() - timedelta(days=jours)).isoformat()


def test_les_trois_fichiers_du_jour_sont_ecrits(archive):
    partage = {"date": "2027-01-01", "textes": {"bluesky": "texte"}}

    ecrits = veille.archiver_rapport("2027-01-01", "<html>rapport</html>", "rapport", partage)

    assert len(ecrits) == 3
    assert (archive / "2027-01-01.html").read_text(encoding="utf-8") == "<html>rapport</html>"
    assert (archive / "2027-01-01.txt").read_text(encoding="utf-8") == "rapport"
    assert json_date(archive / "2027-01-01.partage.json") == "2027-01-01"


def json_date(chemin):
    import json

    return json.loads(chemin.read_text(encoding="utf-8"))["date"]


def test_sans_partage_deux_fichiers_seulement(archive):
    ecrits = veille.archiver_rapport("2027-01-01", "<html>", "texte")

    assert [c.name for c in ecrits] == ["2027-01-01.html", "2027-01-01.txt"]
    assert not (archive / "2027-01-01.partage.json").exists()


def test_un_second_passage_ecrase_le_meme_jour(archive):
    veille.archiver_rapport("2027-01-01", "premier", "premier")
    veille.archiver_rapport("2027-01-01", "second", "second")

    assert (archive / "2027-01-01.txt").read_text(encoding="utf-8") == "second"
    assert len([c for c in archive.iterdir() if c.is_file()]) == 2


def test_les_jours_au_dela_de_la_retention_sont_purges(archive):
    archive.mkdir(parents=True)
    vieux = jour_relatif(veille.ARCHIVE_JOURS + 1)
    recent = jour_relatif(veille.ARCHIVE_JOURS - 1)
    for jour in (vieux, recent):
        (archive / f"{jour}.html").write_text("x", encoding="utf-8")
        (archive / f"{jour}.txt").write_text("x", encoding="utf-8")

    veille.archiver_rapport(jour_relatif(0), "neuf", "neuf")

    assert not (archive / f"{vieux}.html").exists(), "au-delà de la rétention, le jour part"
    assert (archive / f"{recent}.html").exists(), "dans la rétention, il reste"


def test_un_nom_qui_n_est_pas_une_date_n_est_jamais_touche(archive):
    archive.mkdir(parents=True)
    garde = archive / "notes.html"
    garde.write_text("à conserver", encoding="utf-8")
    autre = archive / "2026-13-45.html"     # ressemble à une date, n'en est pas une
    autre.write_text("à conserver", encoding="utf-8")

    veille.archiver_rapport(jour_relatif(0), "neuf", "neuf")

    assert garde.exists() and autre.exists()


def test_l_archivage_cree_le_dossier_absent(archive):
    assert not archive.exists()

    veille.archiver_rapport("2027-01-01", "html", "texte")

    assert archive.is_dir()
