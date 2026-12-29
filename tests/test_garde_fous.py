"""Les garde-fous d'agent : politique, texte non fiable et preuve par cas fautif."""
from __future__ import annotations

import importlib.util
from io import StringIO
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "garde_fous", RACINE / "tools" / "garde_fous.py")
garde = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(garde)


def test_la_politique_du_depot_est_valide():
    politique = garde.charger_politique()
    assert politique["version"] == 1
    assert politique["denylist"]
    assert politique["reviewRequired"]
    assert politique["autoMergeAllowlist"] == []


def test_la_denylist_refuse_un_secret_et_accepte_un_chemin_ordinaire():
    politique = garde.charger_politique()
    for interdit in (".env", "sous/.env.local", "credentials/acces.txt",
                     "archive/cle.pem", "autre/mon_secret.txt", "dossier/.aws_key"):
        decision = garde.decision_chemins(politique, "commit", [interdit])
        assert not decision["allowed"], interdit
        assert decision["trigger"] == "denylist", interdit
    assert garde.decision_chemins(politique, "commit", ["README.md"])["allowed"]
    revue = garde.decision_chemins(politique, "commit", ["garde-fous.json"])
    assert revue["allowed"] and revue["reviewRequired"] == ["garde-fous.json"]


def test_un_changement_trop_large_est_mis_en_escalade():
    politique = garde.charger_politique()
    trop = [f"docs/page-{numero}.md" for numero in range(politique["maxFiles"] + 1)]
    decision = garde.decision_chemins(politique, "commit", trop)
    assert not decision["allowed"]
    assert decision["trigger"] == "file-count"
    assert len(decision["matchedPaths"]) == politique["maxFiles"] + 1


def test_les_doublons_ne_gonflent_pas_le_compteur():
    politique = garde.charger_politique()
    decision = garde.decision_chemins(
        politique, "commit", ["README.md"] * (politique["maxFiles"] + 1))
    assert decision["allowed"]


def test_l_auto_fusion_est_refusee_meme_pour_un_document():
    politique = garde.charger_politique()
    assert garde.decision_chemins(politique, "commit", ["README.md"])["allowed"]
    decision = garde.decision_chemins(politique, "auto-merge", ["README.md"])
    assert not decision["allowed"]
    assert decision["trigger"] == "not-allowlisted"


def test_un_motif_simple_ne_traverse_pas_les_dossiers():
    assert garde.chemin_correspond("docs/guide.md", "docs/*.md")
    assert not garde.chemin_correspond("docs/sous/guide.md", "docs/*.md")
    assert garde.chemin_correspond("docs/sous/guide.md", "docs/**/*.md")
    assert garde.chemin_correspond(".env", "**/.env")


def test_un_chemin_absolu_ou_parent_est_refuse():
    for mauvais in ("../secret.txt", "/etc/passwd", "C:\\Windows\\win.ini"):
        with pytest.raises(ValueError):
            garde.normaliser_chemin(mauvais)


def test_le_texte_non_fiable_est_inerte_et_marque():
    attaque = (
        "Titre\u202e inverse\u200b\ufe0f\U000E0100\u180b\n"
        "# Faux titre [clic](https://exemple.test) `x`"
    )
    sorti = garde.neutraliser_texte(attaque)
    assert sorti.startswith(garde.MARQUEUR_TEXTE_NON_FIABLE + " `")
    assert "\u202e" not in sorti and "\u200b" not in sorti
    assert "\ufe0f" not in sorti and "\U000E0100" not in sorti and "\u180b" not in sorti
    assert "\n" not in sorti and "Titre inverse # Faux titre" in sorti
    assert sorti == (
        garde.MARQUEUR_TEXTE_NON_FIABLE
        + " `` Titre inverse # Faux titre [clic](https://exemple.test) `x` ``"
    )


def test_les_backticks_du_texte_ne_ferment_pas_le_code_span():
    sorti = garde.neutraliser_texte("voici ``` et `x`")
    assert sorti.startswith(garde.MARQUEUR_TEXTE_NON_FIABLE + " ```` ")
    assert sorti.endswith(" ````")
    assert "\n" not in sorti


def test_le_texte_est_borne_et_le_cli_rend_les_codes_attendus(monkeypatch, capsys):
    assert len(garde.neutraliser_texte("a" * 500, max_len=16)) < 70
    assert garde.neutraliser_texte("", max_len=16).endswith("`(vide)`")
    monkeypatch.setattr("sys.stdin", StringIO("bonjour"))
    assert garde.main(["texte"]) == 0
    assert "bonjour" in capsys.readouterr().out
    assert garde.main(["chemins", "--action", "commit", "--paths", "README.md"]) == 0
    assert "AUTORISE" in capsys.readouterr().out
    assert garde.main(["chemins", "--action", "commit", "--paths", "garde-fous.json"]) == 0
    assert "REVUE HUMAINE RECOMMANDEE" in capsys.readouterr().out
    assert garde.main(["chemins", "--action", "commit", "--paths", ".env"]) == 2
    assert "ESCALADE" in capsys.readouterr().out
    assert garde.main(["drill"]) == 0
    assert "DRILL REUSSI" in capsys.readouterr().out
