"""Le budget du run borne aussi la collecte : aucun nouvel essai HTTP apres l'echeance."""
import pytest

import veille


class _SessionInterdite:
    def __init__(self, appels):
        self.appels = appels

    def get(self, *args, **kwargs):
        self.appels.append(args)
        raise AssertionError("aucune requete ne doit partir apres l'echeance")


def test_le_budget_empeche_un_nouvel_essai_http(monkeypatch):
    appels = []
    monkeypatch.setattr(veille, "_ECHEANCE", veille.time.monotonic() - 1)

    with pytest.raises(veille.BudgetCollecteEpulse):
        veille._get_publique(_SessionInterdite(appels), "https://example.test/x")

    assert appels == []
    assert veille._raison_courte(
        veille.BudgetCollecteEpulse("budget de collecte epuise")) == "budget de collecte epuise"


def test_une_source_non_tentee_apres_echeance_est_signalee(monkeypatch):
    monkeypatch.setattr(veille, "_ECHEANCE", veille.time.monotonic() - 1)
    monkeypatch.setattr(veille, "SOURCE_OUTCOMES", {})
    monkeypatch.setattr(veille, "SOURCE_RESULTS", {})
    monkeypatch.setattr(veille, "SOURCES_TENTEES", set())
    appels = []

    articles, erreur = veille._tenter_source(
        "Source budget", lambda: appels.append(1) or ([], None), pour_rss=True)

    assert appels == [] and articles == []
    assert erreur and "budget" in erreur
    assert veille.SOURCE_OUTCOMES["Source budget"].tentatives == 0
    assert veille.SOURCE_OUTCOMES["Source budget"].cause == "budget"
    assert veille.SOURCE_RESULTS["Source budget"][0] is False


def test_le_budget_epuise_rend_le_run_degrade():
    for erreur in ("Source A: budget de collecte epuise",
                   "Source B: unexpected error (BudgetCollecteEpulse)"):
        assert "budget" in veille.degradation_reason([erreur], total_sources=50)
