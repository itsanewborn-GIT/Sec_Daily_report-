"""Add the repository root to sys.path so veille.py can be imported from tests/."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def resolution_publique(monkeypatch):
    """Les tests hors ligne ne resolvent pas de noms : un hote fictif est public."""
    import veille

    monkeypatch.setattr(veille, "_resoudre_adresses", lambda hote: {"93.184.216.34"})


@pytest.fixture(autouse=True)
def historique_alertes_isole(monkeypatch, tmp_path):
    """N'écrit jamais l'historique public des alertes dans le dépôt pendant les tests."""
    import veille

    monkeypatch.setattr(veille, "ALERT_HISTORY_FILE", str(tmp_path / "alertes_publiees.json"))
    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", None)
    veille._LIENS_COURTS.clear()
