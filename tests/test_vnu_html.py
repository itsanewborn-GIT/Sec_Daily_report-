"""Contrôle HTML optionnel du rapport avec le Nu Html Checker (vnu).

Le test est ignoré quand VNU_BIN n'est pas défini. Le workflow manuel
`.github/workflows/vnu.yml` fournit le binaire Linux épinglé par empreinte.
"""
from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

import veille


@pytest.mark.skipif(not os.environ.get("VNU_BIN"),
                    reason="VNU_BIN absent : contrôle vnu optionnel")
def test_le_rapport_html_est_valide_avec_vnu(tmp_path: Path):
    article = veille.Article(
        source="Source exemple",
        title="Faille de démonstration <test> & vérification",
        link="https://example.test/alerte?a=1&b=2",
        date=datetime(2026, 12, 30, 8, tzinfo=timezone.utc),
        detail="Résumé de démonstration pour le contrôle HTML.",
        score=20,
        severity="critical",
        countries=("DE", "BE"),
        stack=("Box",),
        cves=("CVE-2026-61000",),
        ttps=("T1190",),
        actors=("MuddyWater",),
    )
    html = veille.render_html(
        {"Source exemple": [article]},
        ["Source exemple : HTTP 503 (démonstration)"],
        max_articles=100,
    )
    rapport = tmp_path / "rapport.html"
    rapport.write_text(html, encoding="utf-8")

    resultat = subprocess.run(
        [os.environ["VNU_BIN"], "--errors-only", "--format", "json", "--stdout",
         str(rapport)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        check=False,
    )
    assert resultat.returncode == 0, (
        "vnu a rejeté le rapport HTML : " + resultat.stdout + resultat.stderr)
