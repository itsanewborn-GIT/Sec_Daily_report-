"""Historique persistant de santé des sources (schéma SQLite v4)."""
from __future__ import annotations

import sqlite3

import veille


def _base():
    conn = sqlite3.connect(":memory:")
    assert veille.migrer_base(conn, sauvegarde=False) == veille.DB_SCHEMA_VERSION == 4
    return conn


def test_source_runs_conserve_les_champs_de_sante_et_les_borne():
    conn = _base()
    nom = next(s["name"] for s in veille.RSS_SOURCES if not s.get("disabled"))
    outcome = veille.SourceOutcome(nom, "ok", tentatives=1, articles=2, octets=128,
                                   duree_ms=42, cache_age_s=None, cause=None)
    assert veille.record_source_runs(conn, [outcome], run_id="2026-12-27T05:00:00+00:00",
                                     mode="run") == 1
    ligne = veille.historique_source_runs(conn, nom)[0]
    assert ligne == {"run_id": "2026-12-27T05:00:00+00:00", "mode": "run", "nom": nom,
                     "etat": "ok", "tentatives": 1, "articles": 2, "octets": 128,
                     "duree_ms": 42, "cache_age_s": None, "cause": None}
    for i in range(veille.SOURCE_RUNS_MAX_PASSAGES + 5):
        veille.record_source_runs(conn, [outcome], run_id=f"2099-{i:05d}", mode="alerte")
    ids = [r[0] for r in conn.execute("SELECT DISTINCT run_id FROM source_runs ORDER BY run_id")]
    assert len(ids) == veille.SOURCE_RUNS_MAX_PASSAGES
    assert ids[0] == "2099-00005"


def test_detecteur_historique_exige_des_passages_ok_sans_article():
    conn = _base()
    nom = next(s["name"] for s in veille.RSS_SOURCES if not s.get("disabled"))
    for i, (etat, articles) in enumerate((("ok", 0), ("ok", 0), ("ok", 0))):
        veille.record_source_runs(conn, [veille.SourceOutcome(nom, etat, tentatives=1,
                                                               articles=articles)],
                                  run_id=f"a{i}")
    assert nom in veille.sources_silencieuses_historique(conn)
    veille.record_source_runs(conn, [veille.SourceOutcome(nom, "ok", tentatives=1,
                                                           articles=1)], run_id="a3")
    assert nom not in veille.sources_silencieuses_historique(conn)
