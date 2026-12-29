"""Sondes de l'audit sécurité du 20 décembre 2026 (moteur)."""
from __future__ import annotations

import pytest

import veille


def test_smtp_securite_invalide_refusee_par_validate_config(monkeypatch):
    """M-2 : une valeur hors ssl/starttls doit arreter le run, pas retomber sur SSL."""
    monkeypatch.setattr(veille, "SECRETS_RECUS", {
        "EMAIL_USER": "bot@example.com",
        "EMAIL_PASSWORD": "motdepasse",
        "RECIPIENT_EMAIL": "dest@example.com",
    })
    monkeypatch.setattr(veille, "SMTP_SECURITY", "tls")

    with pytest.raises(SystemExit, match="SMTP_SECURITY"):
        veille.validate_config()


def test_smtp_securite_invalide_refusee_avant_tout_envoi(monkeypatch):
    """M-2 : meme un appel direct a send_email refuse la valeur sans ouvrir de connexion."""
    def interdit(*args, **kwargs):
        pytest.fail("aucune connexion SMTP ne doit etre tentee avec une valeur invalide")

    monkeypatch.setattr(veille, "SMTP_SECURITY", "tls")
    monkeypatch.setattr(veille.smtplib, "SMTP_SSL", interdit)
    monkeypatch.setattr(veille.smtplib, "SMTP", interdit)

    with pytest.raises(SystemExit, match="SMTP_SECURITY"):
        veille.send_email(("bot@example.com", "x", "dest@example.com"), "sujet",
                          "<html>corps</html>", "texte")


def test_verrou_etat_non_prepare_refuse_le_run(tmp_path, monkeypatch):
    """M-5 : un open/seek en echec ne doit pas ceder le verrou et laisser le run continuer."""
    monkeypatch.chdir(tmp_path)

    def refuse(*args, **kwargs):
        raise OSError("verrou impossible")

    monkeypatch.setattr("builtins.open", refuse)

    with pytest.raises(veille.EtatVerrouille, match="verrou impossible"), veille.verrou_etat():
        pytest.fail("le run ne doit pas continuer sans exclusion")


@pytest.mark.parametrize(("entree", "travail"), [
    (veille.main, "_main_sous_verrou"),
    (veille.main_alert, "_main_alert_sous_verrou"),
])
def test_main_rend_1_quand_le_verrou_etat_est_indisponible(tmp_path, monkeypatch,
                                                            entree, travail):
    """M-5 : le code de sortie signale l'incident, il ne simule pas un passage reussi."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(veille, travail,
                        lambda: pytest.fail("le moteur ne doit pas travailler sans verrou"))
    monkeypatch.setattr("builtins.open",
                        lambda *args, **kwargs: (_ for _ in ()).throw(
                            OSError("verrou impossible")))

    assert entree() == 1
