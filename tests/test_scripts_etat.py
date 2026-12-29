"""m-101 : le jeton d'etat ne doit pas apparaitre dans les arguments d'un processus."""
from pathlib import Path

RACINE = Path(__file__).resolve().parents[1]


def test_le_jeton_ne_passe_pas_par_argv():
    texte = (RACINE / "scripts" / "etat_sauvegarder.sh").read_text(encoding="utf-8")
    assert "x-access-token:${GH_TOKEN}@" not in texte
    assert "credential.helper" in texte


def test_la_file_des_alertes_en_attente_survit_aux_runners_github():
    """Un état absent de ces deux listes ne survit pas d'un passage CI au suivant."""
    for nom in ("etat_restaurer.sh", "etat_sauvegarder.sh"):
        texte = (RACINE / "scripts" / nom).read_text(encoding="utf-8")
        ligne = next(l for l in texte.splitlines() if l.startswith("FICHIERS=("))
        assert "alertes_en_attente.json" in ligne.split()


def test_l_historique_public_des_alertes_survit_aux_runners_github():
    for nom in ("etat_restaurer.sh", "etat_sauvegarder.sh"):
        texte = (RACINE / "scripts" / nom).read_text(encoding="utf-8")
        ligne = next(l for l in texte.splitlines() if l.startswith("FICHIERS=("))
        assert "alertes_publiees.json" in ligne.split()
    assert "alertes_publiees.json" in (RACINE / ".gitignore").read_text(encoding="utf-8").splitlines()


def test_la_memoire_vuldb_est_ignoree_et_survit_aux_runners():
    for nom in ("etat_restaurer.sh", "etat_sauvegarder.sh"):
        texte = (RACINE / "scripts" / nom).read_text(encoding="utf-8")
        ligne = next(l for l in texte.splitlines() if l.startswith("FICHIERS=("))
        assert "vuldb_seen.json" in ligne.split(), nom
    assert "vuldb_seen.json" in (RACINE / ".gitignore").read_text(encoding="utf-8").splitlines()
