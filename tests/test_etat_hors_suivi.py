"""Hygiène : les fichiers d'état écrits par un run ne salissent pas l'arbre suivi."""
from __future__ import annotations

from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def test_partage_json_est_ignore():
    """m-15 (audit du 20 décembre) : partage.json est écrit à la racine à chaque run."""
    lignes = (RACINE / ".gitignore").read_text(encoding="utf-8").splitlines()

    assert "partage.json" in [ligne.strip() for ligne in lignes]
