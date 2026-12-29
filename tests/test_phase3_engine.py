"""Phase 3 : score fantôme, preuves consolidées, migration v3 et comparaison."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

import veille


def _art(**modifications):
    valeurs = {
        "source": "CERT-FR", "title": "Avis", "link": "https://example.test/a",
        "date": datetime(2026, 12, 21, tzinfo=timezone.utc),
    }
    valeurs.update(modifications)
    return veille.Article(**valeurs)


def test_signaux_du_texte_conservent_exactement_le_score_reel():
    textes = [
        "CVE-2026-1234 is actively exploited in ransomware attacks",
        "CVE-2026-0002: zero-day proof of concept for a critical RCE",
        "Not exploited in the wild: CVE-2026-0003 fixed by update",
        "Data breach: 4 million accounts exposed by an APT in Belgium",
        "Simple maintenance release without security keyword",
    ]
    attendus = [
        {"cve": 3, "rancon": 3, "exploitation": 6},
        {"cve": 3, "zero_jour": 4, "menace": 3},
        {"cve": 3},
        {"fuite": 8, "pays": 3},
        {},
    ]
    for texte, attendu in zip(textes, attendus, strict=True):
        signaux = veille.signaux_du_texte(texte)
        assert signaux == attendu
        assert veille.compute_criticality(texte)[0] == sum(attendu.values())
    signaux = veille.signaux_du_texte(textes[0])
    assert signaux["exploitation"] == 6 and signaux["rancon"] == 3
    assert veille.signaux_du_texte(textes[2]).get("exploitation") is None


def test_une_exploitation_confirmee_ne_vaut_qu_un_niveau():
    article = _art(
        source=veille.SOURCE_KEV, score=99, severity="🔴", tags="🔥 ⚔️ SSVC:active",
        signaux_texte={"exploitation": 6, "cve": 3, "rancon": 3},
        exploitation_externe="confirmee", rancon_confirmee=True,
        ssvc={"Exploitation": "active", "Automatable": "yes", "Technical Impact": "total"},
        epss=0.8, cvss=9.8, corroboration_independante=3,
    )

    score, detail = veille.evaluer_score_fantome(article)

    assert detail["exploitation"] == 6
    assert detail["rancon"] == 5 and detail["epss"] == 4 and detail["gravite"] == 2
    assert detail["corroboration"] == 3 and detail["contexte"] == 1
    assert "fiabilite_source" not in detail       # registre d'exploitation exclu
    assert score == sum(detail.values()) == 25
    assert (article.score, article.severity, article.tags) == (
        99, "🔴", "🔥 ⚔️ SSVC:active")


def test_un_module_metasploit_reste_un_poc_dans_le_score_fantome():
    article = _art(source=veille.SOURCE_METASPLOIT, score=9, severity="🟠",
                   signaux_texte={"cve": 3}, exploitation_externe="poc")

    score, detail = veille.evaluer_score_fantome(article)

    assert detail["exploitation"] == 2
    assert detail["fiabilite_source"] == veille.SOURCE_WEIGHTS[veille.SOURCE_METASPLOIT]
    assert score == 8
    assert article.score == 9 and article.severity == "🟠"


def test_la_corroboration_independante_exclut_les_registres_d_exploitation():
    registres = {veille.SOURCE_KEV, veille.SOURCE_VULNCHECK, veille.SOURCE_EUVD}
    reg = _art(cves=("CVE-2026-1000",), score=10, severity="🔴")
    veille.apply_corroboration({"X": [reg]}, {"CVE-2026-1000": registres})

    assert reg.corroborated_forts == 3
    assert reg.corroboration_independante == 0
    _, detail = veille.evaluer_score_fantome(reg)
    assert "corroboration" not in detail
    assert reg.score == 10 + veille.CORROBORATION_BONUS

    independants = {veille.SOURCE_NVD, veille.SOURCE_GITHUB, "CERT-FR"}
    article = _art(cves=("CVE-2026-1001",), score=10, severity="🔴")
    veille.apply_corroboration({"X": [article]}, {"CVE-2026-1001": independants})
    assert article.corroboration_independante == 3
    _, detail = veille.evaluer_score_fantome(article)
    assert detail["corroboration"] == veille.CORROBORATION_BONUS


def test_appliquer_le_score_fantome_ne_change_pas_le_reel_ni_les_alertes():
    article = _art(score=4, severity="🟠", tags="💥", epss=0.8,
                   signaux_texte={"exploitation": 6, "cve": 3},
                   cves=("CVE-2026-2000",), stack=("Box",))
    avant = (article.score, article.severity, article.tags)
    groupes = {"X": [article]}
    selection_avant = veille.preselect(groupes, set())
    assert selection_avant == groupes
    assert veille.choose_alerts(groupes, set()) == []

    assert veille.appliquer_score_fantome(groupes) == 1
    assert (article.score, article.severity, article.tags) == avant
    assert veille.preselect(groupes, set()) == selection_avant
    assert article.score_fantome >= veille.ALERT_THRESHOLD
    assert veille.choose_alerts(groupes, set()) == []
    assert veille.appliquer_score_fantome(groupes) == 0


def test_migration_v2_vers_version_courante_cree_les_tables_et_sauvegarde(tmp_path):
    chemin = tmp_path / "stats.db"
    conn = sqlite3.connect(chemin)
    veille._migration_1(conn)
    veille._migration_2(conn)
    conn.execute("PRAGMA user_version = 2")
    conn.execute("INSERT INTO cves (cve, vue_le) VALUES ('CVE-2020-0001', '2026-12-20')")
    conn.commit()

    assert veille.migrer_base(conn, sauvegarde=True, chemin=chemin) == veille.DB_SCHEMA_VERSION

    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == veille.DB_SCHEMA_VERSION
        assert conn.execute("SELECT cve FROM cves").fetchone() == ("CVE-2020-0001",)
        tables = {ligne[0] for ligne in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "scores_fantomes" in tables
        assert "source_runs" in tables
    finally:
        conn.close()
    assert len(list(tmp_path.glob("stats.db.bak-v2-*"))) == 1
    relu = sqlite3.connect(tmp_path / "stats.db")
    try:
        assert relu.execute("PRAGMA user_version").fetchone()[0] == veille.DB_SCHEMA_VERSION
    finally:
        relu.close()


def test_store_stats_ecrit_et_met_a_jour_le_score_fantome(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    conn = veille.open_db()
    assert conn is not None
    try:
        article = _art(score=8, severity="🟠", score_fantome=11,
                       detail_score_fantome={"exploitation": 6, "epss": 4})
        veille.store_stats(conn, {"CERT-FR": [article]}, {}, "2026-12-21")
        ligne = conn.execute(
            "SELECT score_reel, score_fantome, seuil_alerte, version, detail "
            "FROM scores_fantomes WHERE jour='2026-12-21'").fetchone()
        assert ligne[:4] == (8, 11, veille.ALERT_THRESHOLD, veille.SCORE_FANTOME_VERSION)
        assert json.loads(ligne[4]) == {"epss": 4, "exploitation": 6}

        article.score_fantome = 7
        article.detail_score_fantome = {"exploitation": 6}
        veille.store_stats(conn, {"CERT-FR": [article]}, {}, "2026-12-21")
        assert conn.execute("SELECT COUNT(*) FROM scores_fantomes").fetchone()[0] == 1
        assert conn.execute("SELECT score_fantome FROM scores_fantomes").fetchone()[0] == 7
        conn.execute(
            "INSERT INTO scores_fantomes (lien, jour, score_reel, score_fantome, version, "
            "detail) VALUES ('https://example.test/ancien', '2020-01-01', 1, 1, 1, '{}')")
        veille.store_stats(conn, {"CERT-FR": [article]}, {}, "2026-12-21")
        assert conn.execute(
            "SELECT COUNT(*) FROM scores_fantomes WHERE jour='2020-01-01'").fetchone()[0] == 0
    finally:
        conn.close()
    veille.store_stats(None, {}, {}, "2026-12-21")


def test_une_table_fantome_absente_ne_laisse_pas_les_stats_reelles_a_moitie(
        tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    conn = veille.open_db()
    assert conn is not None
    try:
        conn.execute("DROP TABLE scores_fantomes")
        conn.commit()
        article = _art(score=8, severity="🟠", cves=("CVE-2026-1000",))
        infos = {"CVE-2026-1000": {"epss": 0.2, "cvss": 8.0, "produit": "Vendor Product"}}

        veille.store_stats(conn, {"CERT-FR": [article]}, infos, "2026-12-21")

        assert not conn.in_transaction
        assert conn.execute("SELECT COUNT(*) FROM articles").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 1
    finally:
        conn.close()


def test_comparer_scores_fantomes_mesure_rangs_et_franchissements():
    conn = sqlite3.connect(":memory:")
    veille._migration_3(conn)
    lignes = [
        ("A", 12, 8, 14, {"exploitation": 6, "epss": 4}),
        ("B", 9, 11, 14, {"exploitation": 6}),
        ("C", 7, 7, 14, {"cve": 3}),
        ("D", 4, 6, 5, {"epss": 2, "cve": 3}),
        ("Ancien-format", 99, 99, 14, {"exploitation": 6}),
    ]
    for lien, reel, fantome, seuil, detail in lignes:
        version = 2 if lien == "Ancien-format" else 1
        conn.execute(
            "INSERT INTO scores_fantomes (lien, jour, source, date_publication, score_reel, "
            "score_fantome, seuil_alerte, version, detail) VALUES (?,?,?,?,?,?,?,?,?)",
            (lien, "2026-12-21", "CERT-FR", "2026-12-21T10:00:00+00:00",
             reel, fantome, seuil, version, json.dumps(detail)))
    conn.commit()

    resultat = veille.comparer_scores_fantomes(conn, k=1)
    try:
        jour = resultat["jours"][0]
        assert resultat["n"] == 4 and resultat["k"] == 1
        assert jour["overlap"] == 0.0 and jour["tau"] == 0.6667
        assert jour["franchissent_critique"] == 1 and jour["quittent_critique"] == 1
        assert jour["franchissent_important"] == 1 and jour["franchissent_alerte"] == 1
        assert jour["transitions"]["franchissent_critique"] == ["B"]
        assert jour["transitions"]["quittent_critique"] == ["A"]
        assert resultat["tau_moyen"] == 0.6667 and resultat["jours_avec_tau"] == 1
        assert resultat["categories_moyennes"] == {
            "exploitation": 3.0, "epss": 1.5, "cve": 1.5}
        assert veille.comparer_scores_fantomes(
            conn, depuis="2027-01-01", jusqu="2027-01-02")["n"] == 0
    finally:
        conn.close()
    vide = veille.comparer_scores_fantomes(None)
    assert vide["n"] == 0 and vide["jours"] == [] and vide["tau_moyen"] is None
    assert vide["version"] == veille.SCORE_FANTOME_VERSION
    assert veille._kendall_tau_b([1, 2, 3], [1, 2, 3]) == 1
    assert veille._kendall_tau_b([1, 2, 3], [3, 2, 1]) == -1
    assert veille._kendall_tau_b([1, 1], [1, 1]) is None


def test_les_publications_d_un_meme_editeur_ne_comptent_qu_une_famille():
    assert set(veille.FAMILLES_SOURCES) <= set(veille.SOURCE_WEIGHTS)
    cisa = _art(cves=("CVE-2026-1002",), score=10)
    veille.apply_corroboration(
        {"X": [cisa]},
        {"CVE-2026-1002": {"CISA KEV", "CISA Advisories", "CISA ICS Advisories"}})
    assert cisa.corroborated_forts == 3
    assert cisa.corroboration_independante == 1

    logiciel = _art(cves=("CVE-2026-1003",), score=10)
    veille.apply_corroboration(
        {"X": [logiciel]},
        {"CVE-2026-1003": {"Microsoft MSRC", "Microsoft Security", "CERT-FR"}})
    assert logiciel.corroboration_independante == 2
