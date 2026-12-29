"""Le pool API est borne, ordonne et donne une session par fil."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

import veille


def test_le_pool_api_parallelise_avec_une_session_par_fil_et_garde_l_ordre(monkeypatch):
    barriere = threading.Barrier(2, timeout=5)
    vus: list[object] = []
    appels: list[str] = []

    def collecteur(nom: str):
        def f(session, since, seen):
            appels.append(nom)
            vus.append(session)
            barriere.wait()             # sequentiel = deadlock, le test echoue
            return [nom], None
        return f

    monkeypatch.setattr(veille, "COLLECTEURS", (
        ("Source A", collecteur("Source A")),
        ("Source B", collecteur("Source B")),
    ))
    monkeypatch.setattr(veille, "thread_session", lambda: object())
    session_appelant = object()

    resultats = veille.collecter_apis(session_appelant, datetime.now(timezone.utc), set())

    assert [articles for articles, _ in resultats] == [["Source A"], ["Source B"]]
    assert [erreur for _, erreur in resultats] == [None, None]
    assert sorted(appels) == ["Source A", "Source B"]
    assert len(vus) == 2 and all(session is not session_appelant for session in vus)
    assert vus[0] is not vus[1]
    # pool.map rend un resultat par tache dans l'ordre de COLLECTEURS.


def test_le_pool_serialise_ipv4_only_sans_faire_echouer_les_collecteurs(monkeypatch):
    """Regression du 26 décembre : trois collecteurs API peuvent demander le verrou DNS."""
    premier_entre = threading.Event()
    liberer = threading.Event()
    entrees: list[str] = []
    fins: list[str] = []

    def collecteur(nom: str):
        def f(session, since, seen):
            with veille.ipv4_only():
                entrees.append(nom)
                if len(entrees) == 1:
                    premier_entre.set()
                    assert liberer.wait(5), "le test n'a pas libere le premier collecteur"
            # Cette ligne n'est atteinte que si le contexte DNS s'est termine correctement.
            fins.append(nom)
            return [nom], None
        return f

    monkeypatch.setattr(veille, "COLLECTEURS", (
        ("Ransomware.live (victims)", collecteur("Ransomware.live (victims)")),
        ("Ransomware.live (PRO TAXII)", collecteur("Ransomware.live (PRO TAXII)")),
        ("RansomLook", collecteur("RansomLook")),
    ))
    monkeypatch.setattr(veille, "thread_session", lambda: object())
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "cle-de-test")

    resultats: list[object] = []
    fil = threading.Thread(target=lambda: resultats.extend(
        veille.collecter_apis(object(), datetime.now(timezone.utc), set())))
    fil.start()
    try:
        assert premier_entre.wait(5)
        # Laisse aux deux autres fils le temps d'atteindre le verrou. Avant le correctif,
        # ils levaient immediatement RuntimeError au lieu d'attendre.
        time.sleep(0.2)
        liberer.set()
        fil.join(8)
        assert not fil.is_alive()
    finally:
        liberer.set()
        fil.join(2)

    assert sorted(fins) == ["RansomLook", "Ransomware.live (PRO TAXII)",
                            "Ransomware.live (victims)"]
    assert resultats and all(erreur is None for _, erreur in resultats)
