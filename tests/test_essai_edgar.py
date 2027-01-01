"""Mode `--essai-edgar` : interroger le collecteur SEC seul, sans configuration ni état.

Ce mode existe pour une question précise — « cette machine, avec cet agent, obtient-elle une
réponse de la SEC ? » — qui se posait jusqu'ici en écrivant un script jetable. Les tests
ci-dessous vérifient le câblage : la fenêtre annoncée, la session fournie, la raison d'un
échec, et le fait que rien n'est écrit au passage.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

import veille


class SessionFactice:
    """Session inerte : le collecteur est remplacé, aucun appel réseau n'a lieu."""

    def __init__(self):
        self.appels = 0


def article(titre: str = "Example Corp — 8-K, Item 1.05"):
    return veille.Article(
        source=veille.SOURCE_EDGAR,
        title=titre,
        link="https://www.sec.gov/Archives/edgar/data/1/000000000126000001/doc.htm",
        date=datetime(2026, 12, 29, tzinfo=timezone.utc),
    )


def test_l_essai_rend_les_depots_et_sort_en_succes(monkeypatch, capsys):
    recu = {}

    def faux_collecteur(session, depuis):
        recu["session"] = session
        recu["depuis"] = depuis
        return [article()], None

    monkeypatch.setattr(veille, "collect_edgar_item_105", faux_collecteur)
    session = SessionFactice()

    code = veille.main_essai_edgar(7, session=session)

    sortie = capsys.readouterr().out
    assert code == 0
    assert recu["session"] is session, "la session fournie doit être celle utilisée"
    assert "dépôts retenus : 1" in sortie
    assert "Example Corp" in sortie
    assert "https://www.sec.gov/Archives/edgar/data/1/" in sortie
    assert "erreur         : aucune" in sortie


def test_la_fenetre_annoncee_est_celle_qui_est_lue(monkeypatch, capsys):
    """Un essai qui annonce 7 jours doit interroger 7 jours, plancher EDGAR_DAYS compris."""
    vus = []
    monkeypatch.setattr(veille, "collect_edgar_item_105",
                        lambda session, depuis: (vus.append(depuis), ([], None))[1])

    veille.main_essai_edgar(7, session=SessionFactice())

    assert len(vus) == 1
    ecart = datetime.now(timezone.utc) - vus[0]
    assert abs(ecart.total_seconds() - 7 * 86400) < 120
    assert "(7 j)" in capsys.readouterr().out


def test_un_echec_du_collecteur_sort_en_erreur_et_dit_pourquoi(monkeypatch, capsys):
    monkeypatch.setattr(
        veille, "collect_edgar_item_105",
        lambda session, depuis: ([], f"{veille.SOURCE_EDGAR}: 403 SEC : outil non déclaré"))

    code = veille.main_essai_edgar(7, session=SessionFactice())

    sortie = capsys.readouterr().out
    assert code == 1
    assert "403 SEC : outil non déclaré" in sortie
    assert "dépôts retenus : 0" in sortie


def test_l_adresse_de_contact_n_est_jamais_imprimee(monkeypatch, capsys):
    """Elle est une donnée personnelle, et un essai lancé depuis la CI écrit dans un journal
    public : l'essai dit qu'un contact est déclaré, jamais lequel."""
    monkeypatch.setattr(veille, "collect_edgar_item_105", lambda session, depuis: ([], None))
    monkeypatch.setenv("EMAIL_USER", "contact@example.com")

    code = veille.main_essai_edgar(1, session=SessionFactice())

    sortie = capsys.readouterr().out
    assert code == 0
    assert "contact@example.com" not in sortie
    assert "contact déclaré : oui" in sortie
    assert "example.com" not in sortie


def test_sans_contact_l_essai_le_dit_au_lieu_de_le_taire(monkeypatch, capsys):
    monkeypatch.setattr(veille, "collect_edgar_item_105",
                        lambda session, depuis: ([], None))
    monkeypatch.setattr(veille, "agent_declare", lambda: None)

    veille.main_essai_edgar(1, session=SessionFactice())

    assert "aucun contact" in capsys.readouterr().out


@pytest.mark.parametrize("arguments, attendu", [
    ([], veille.EDGAR_DAYS),
    (["--essai-edgar"], veille.EDGAR_DAYS),
    (["--essai-edgar", "14"], 14),
    (["--preview", "--essai-edgar", "3"], 3),
])
def test_la_fenetre_se_lit_sur_la_ligne_de_commande(arguments, attendu):
    assert veille._jours_essai_edgar(arguments) == attendu


@pytest.mark.parametrize("arguments", [
    ["--essai-edgar", "sept"],
    ["--essai-edgar", "0"],
    ["--essai-edgar", "366"],
])
def test_une_fenetre_illisible_est_refusee(arguments):
    """Mieux vaut refuser que lire une autre fenêtre que celle demandée."""
    with pytest.raises(SystemExit):
        veille._jours_essai_edgar(arguments)


def test_le_mode_est_cable_dans_le_point_d_entree():
    """Garde-fou : sans ce câblage, la fonction existerait sans être joignable."""
    source = veille.__loader__.get_source(veille.__name__)
    bloc = source[source.rindex('if __name__ == "__main__":'):]
    assert '"--essai-edgar" in sys.argv[1:]' in bloc
    assert "main_essai_edgar(" in bloc
