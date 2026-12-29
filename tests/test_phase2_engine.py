"""Phase 2 : migrations SQLite, santé des sources et contrat de run."""
from __future__ import annotations

import logging
import random
import sqlite3
from datetime import datetime, timezone

import pytest
import requests

import veille


def _ancienne_base(chemin) -> None:
    conn = sqlite3.connect(chemin)
    conn.executescript(
        """
        CREATE TABLE articles (
            lien TEXT PRIMARY KEY, vu_le TEXT NOT NULL, source TEXT, categorie TEXT,
            titre TEXT, score INTEGER, criticite TEXT, nb_cves INTEGER, ransomware INTEGER
        );
        CREATE TABLE cves (
            cve TEXT PRIMARY KEY, vue_le TEXT NOT NULL, epss REAL, cvss REAL,
            kev INTEGER DEFAULT 0
        );
        CREATE TABLE meta (cle TEXT PRIMARY KEY, valeur TEXT NOT NULL);
        CREATE TABLE sources (
            nom TEXT PRIMARY KEY, url TEXT, categorie TEXT, poids INTEGER,
            dernier_ok TEXT, dernier_article TEXT,
            erreurs_consecutives INTEGER DEFAULT 0, type_erreur TEXT,
            derniere_erreur TEXT, total_articles INTEGER DEFAULT 0
        );
        INSERT INTO cves (cve, vue_le, epss, cvss, kev)
            VALUES ('CVE-2020-0001', '2026-12-20', 0.1, 7.5, 0);
        INSERT INTO sources (nom, url, dernier_ok)
            VALUES ('CERT-FR', 'https://example.test/feed', '2026-12-20');
        """
    )
    conn.commit()
    conn.close()


def test_open_db_migre_une_ancienne_base_et_sauvegarde_avant(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _ancienne_base(tmp_path / "stats.db")

    conn = veille.open_db()

    assert conn is not None
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == veille.DB_SCHEMA_VERSION
        colonnes_cves = {r[1] for r in conn.execute("PRAGMA table_info(cves)")}
        colonnes_sources = {r[1] for r in conn.execute("PRAGMA table_info(sources)")}
        assert {"ransomware", "produit"} <= colonnes_cves
        assert "candidat" in colonnes_sources
        assert conn.execute("SELECT cve FROM cves").fetchone() == ("CVE-2020-0001",)
        assert conn.execute("SELECT nom FROM sources").fetchone() == ("CERT-FR",)
    finally:
        conn.close()

    sauvegardes = list(tmp_path.glob("stats.db.bak-v0-*"))
    assert len(sauvegardes) == 1
    avant = sqlite3.connect(sauvegardes[0])
    try:
        assert avant.execute("PRAGMA user_version").fetchone()[0] == 0
        assert "candidat" not in {r[1] for r in avant.execute("PRAGMA table_info(sources)")}
    finally:
        avant.close()


def test_open_db_cree_une_base_neuve_deja_a_la_version_courante(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    conn = veille.open_db()

    assert conn is not None
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == veille.DB_SCHEMA_VERSION
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert {"articles", "cves", "meta", "sources"} <= tables
    finally:
        conn.close()
    assert list(tmp_path.glob("stats.db.bak-*")) == []


def test_la_migration_est_une_transaction_par_palier(tmp_path):
    conn = sqlite3.connect(tmp_path / "stats.db")
    try:
        def premier(connexion):
            connexion.execute("CREATE TABLE premier (x INTEGER)")

        def second_casse(connexion):
            connexion.execute("CREATE TABLE second (x INTEGER)")
            raise RuntimeError("panne simulee")

        with pytest.raises(veille.ErreurMigration):
            veille.migrer_base(conn, (premier, second_casse), sauvegarde=False)

        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert "premier" in tables and "second" not in tables
    finally:
        conn.close()


def test_une_base_plus_recente_est_refusee_avec_un_mot_lisible(tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    conn = sqlite3.connect(tmp_path / "stats.db")
    conn.execute(f"PRAGMA user_version = {veille.DB_SCHEMA_VERSION + 1}")
    conn.close()

    with caplog.at_level(logging.WARNING):
        assert veille.open_db() is None

    assert "plus recente" in caplog.text.lower() or "plus récente" in caplog.text.lower()
    assert "version" in caplog.text.lower()


# --- SourceOutcome et politique de nouvelle tentative -----------------------


def _article_p2(source="Flux test"):
    return veille.Article(
        source=source, title="t", link="https://example.test/p2",
        date=datetime.now(timezone.utc),
    )


def test_les_outcomes_distinguent_desactivee_et_non_configuree(monkeypatch):
    monkeypatch.delenv("VULNCHECK_API_KEY", raising=False)
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.setattr(veille, "RANSOMWARE_API_KEY", "")

    veille._initialiser_outcomes()

    assert veille.SOURCE_OUTCOMES["CERT Santé (FR)"].etat == "desactivee"
    assert veille.SOURCE_OUTCOMES[veille.SOURCE_VULNCHECK].etat == "non_configuree"
    assert veille.SOURCE_OUTCOMES[veille.SOURCE_RANSOMWARE_TAXII].etat == "non_configuree"
    assert veille.SOURCES_TENTEES == set()


def test_une_source_tentee_produit_un_outcome_complet():
    veille._initialiser_outcomes()

    def fonction():
        veille._compter_octets(512)
        return [_article_p2()], None

    articles, erreur = veille._tenter_source("Flux test", fonction)
    outcome = veille.SOURCE_OUTCOMES["Flux test"]

    assert erreur is None and len(articles) == 1
    assert outcome.tentatives == 1 and outcome.articles == 1
    assert outcome.octets == 512 and outcome.duree_ms >= 0
    assert outcome.etat == "ok" and outcome.cache_age_s is None


@pytest.mark.parametrize("message,cause", [
    ("X: HTTP 429 quota", "quota"),
    ("X: HTTP 401 unauthorized", "auth"),
    ("X: HTTP 403 waf", "waf"),
    ("X: timeout depasse", "reseau"),
])
def test_un_echec_porte_une_cause_distincte(message, cause):
    veille._initialiser_outcomes()
    veille._tenter_source("X", lambda: ([], message))

    outcome = veille.SOURCE_OUTCOMES["X"]

    assert outcome.etat == "erreur" and outcome.cause == cause


def test_un_cache_de_secours_est_un_etat_propre_avec_age():
    veille._initialiser_outcomes()
    veille.CACHE_FALLBACKS[veille.SOURCE_KEV] = 7200

    veille._tenter_source(veille.SOURCE_KEV, lambda: ([_article_p2(veille.SOURCE_KEV)], None))

    outcome = veille.SOURCE_OUTCOMES[veille.SOURCE_KEV]
    assert outcome.etat == "cache_perime" and outcome.cache_age_s == 7200


def test_le_rapport_montre_la_sante_par_source_et_les_non_tentatives():
    outcomes = [
        veille.SourceOutcome("A", "ok", tentatives=1, articles=2),
        veille.SourceOutcome("B", "erreur", tentatives=1, cause="reseau"),
        veille.SourceOutcome("C", "cache_perime", tentatives=1, cache_age_s=3600),
        veille.SourceOutcome("D", "non_configuree"),
        veille.SourceOutcome("E", "desactivee"),
    ]

    html = veille.render_html({}, [], max_articles=10, source_outcomes=outcomes)
    texte = veille.render_text({}, [], max_articles=10, source_outcomes=outcomes)

    for rendu in (html, texte):
        assert "Source health" in rendu
        assert "3 attempted" in rendu and "1 ok" in rendu
        assert "1 error(s)" in rendu and "1 cache fallback" in rendu
        assert "1 not configured (D)" in rendu and "1 disabled (E)" in rendu


def test_le_html_centre_le_titre_et_reduit_les_deux_diagnostics():
    outcomes = [veille.SourceOutcome("A", "ok", tentatives=1, articles=2)]
    html = veille.render_html({}, [], max_articles=10, source_outcomes=outcomes,
                              silent=[("Source X", 3, 30)])

    assert '<h1 style="color:#d9534f;border-bottom:2px solid #d9534f;text-align:center">' in html
    for marqueur in ("Source health", "Silent sources"):
        position = html.index(marqueur)
        debut = html.rfind("<p", 0, position)
        balise = html[debut:html.index(">", debut) + 1]
        assert "font-size:12px" in balise


def test_le_ttp_rejoint_le_detail_sans_ligne_separee_dans_le_html():
    detail = "RansomLook claim — unverified. Group volume: 13 claims"
    for score in (0, 20):
        article = veille.Article(
            source=veille.SOURCE_RANSOMLOOK, title="ENTREPRISE By groupe",
            link="https://example.test/ransomlook", date=datetime.now(timezone.utc),
            detail=detail, score=score, ttps=("T1486",),
        )
        html = veille.render_html({veille.SOURCE_RANSOMLOOK: [article]}, [], max_articles=10)
        assert "claims</small> <small>TTP T1486</small>" in html
        assert "<br><small>TTP T1486" not in html


def test_la_session_honore_un_retry_after_borne_et_gigue(monkeypatch):
    session = veille.create_session()
    retry = session.get_adapter("https://").max_retries
    assert isinstance(retry, veille._RetryAvecGigue)
    assert retry.respect_retry_after_header is True
    assert retry.retry_after_max == veille.RETRY_AFTER_MAX
    assert retry.backoff_jitter == veille.RETRY_GIGUE_MAX

    class Reponse:
        headers = {"Retry-After": "3600"}

    attentes = []
    monkeypatch.setattr(veille.time, "sleep", attentes.append)
    monkeypatch.setattr(veille.random, "uniform", lambda bas, haut: 0.25)
    essai = veille._RetryAvecGigue(
        total=1, status_forcelist=(429,), respect_retry_after_header=True,
        retry_after_max=veille.RETRY_AFTER_MAX,
    )

    essai.sleep(Reponse())

    assert attentes == [veille.RETRY_AFTER_MAX + 0.25]
    assert getattr(veille._local, "next_attempt_at", None)


def test_un_retry_error_http_429_reste_une_erreur_http_lisible():
    exc = requests.exceptions.RetryError(
        "HTTPSConnectionPool: Max retries exceeded (Caused by ResponseError("
        "'too many 429 error responses'))"
    )

    assert veille._raison_courte(exc) == "HTTP 429"
    assert veille._error_kind("HTTP 429") == "quota"


# --- Événement final de run ------------------------------------------------


def test_l_evenement_final_est_versionne_et_porte_les_compteurs(tmp_path, monkeypatch):
    import json

    sortie = tmp_path / "run.json"
    monkeypatch.setattr(veille, "RUN_EVENT_FILE", str(sortie))
    monkeypatch.setenv("EDITION_ID", "direction")
    veille._initialiser_outcomes()
    veille.SOURCE_OUTCOMES["A"] = veille.SourceOutcome("A", "ok", tentatives=1, articles=3)
    veille.SOURCE_OUTCOMES["B"] = veille.SourceOutcome(
        "B", "erreur", tentatives=1, cause="reseau")
    veille._evenement_debut("daily")
    veille.ETAT_DB.update(open=True, schema_version=veille.DB_SCHEMA_VERSION)
    veille._ajouter_livraison("email", "message", "delivered")
    veille._etat_run("sent")
    veille._evenement_finaliser(0)

    evenement = json.loads(sortie.read_text(encoding="utf-8"))

    assert evenement["schema"] == veille.RUN_EVENT_SCHEMA
    assert evenement["version"] == veille.RUN_EVENT_VERSION == 1
    assert evenement["mode"] == "daily" and evenement["status"] == "sent"
    assert evenement["exit_code"] == 0 and evenement["duration_ms"] >= 0
    assert evenement["edition_id"] == "direction"
    assert evenement["sources"]["attempted"] == 2
    assert evenement["sources"]["ok"] == 1 and evenement["sources"]["error"] == 1
    assert evenement["db"] == {"open": True, "schema_version": veille.DB_SCHEMA_VERSION}
    assert evenement["deliveries"] == [
        {"canal": "email", "objet": "message", "etat": "delivered"}]


def test_un_evenement_non_termine_reste_un_refus_explicite(tmp_path, monkeypatch):
    import json

    sortie = tmp_path / "run.json"
    monkeypatch.setattr(veille, "RUN_EVENT_FILE", str(sortie))
    veille._initialiser_outcomes()
    veille._evenement_debut("alert")

    veille._evenement_finaliser(1)

    evenement = json.loads(sortie.read_text(encoding="utf-8"))
    assert evenement["status"] == "refused"
    assert evenement["reason"] == "not_finished"
    assert evenement["exit_code"] == 1


# --- Livraisons par canal et pièce jointe ---------------------------------


class _PieceFactice:
    def __init__(self, sous_type):
        self._sous_type = sous_type

    def get_content_disposition(self):
        return "attachment"

    def get_content_subtype(self):
        return self._sous_type


class _MessageFactice:
    def __init__(self, *sous_types):
        self._pieces = [_PieceFactice(s) for s in sous_types]

    def walk(self):
        return [*self._pieces]


def test_un_envoi_reussi_trace_le_message_et_ses_pieces(monkeypatch):
    veille.DELIVERY_RESULTS.clear()
    monkeypatch.setattr(veille, "build_message", lambda *a, **k: _MessageFactice("pdf", "jpeg"))
    appels = []
    monkeypatch.setattr(veille, "_envoyer_email", lambda *a, **k: appels.append(k))

    veille.send_email(("bot@example.test", "secret", "dest@example.test"),
                      "sujet", "html", "texte", copie="rapport")

    assert appels and appels[0]["copie"] == "rapport"
    assert veille.DELIVERY_RESULTS == [
        {"canal": "email", "objet": "message", "etat": "delivered"},
        {"canal": "email", "objet": "attachment:pdf", "etat": "delivered"},
        {"canal": "email", "objet": "attachment:jpeg", "etat": "delivered"},
    ]


def test_un_timeout_apres_envoi_est_incertain_pas_un_echec(monkeypatch):
    veille.DELIVERY_RESULTS.clear()
    monkeypatch.setattr(veille, "build_message", lambda *a, **k: _MessageFactice("pdf"))

    def incertain(*a, **k):
        raise veille.LivraisonIncertaine("timeout")

    monkeypatch.setattr(veille, "_envoyer_email", incertain)
    with pytest.raises(veille.LivraisonIncertaine):
        veille.send_email(("bot@example.test", "secret", "dest@example.test"),
                          "sujet", "html", "texte")

    assert [d["etat"] for d in veille.DELIVERY_RESULTS] == ["uncertain", "uncertain"]
    assert not any("http" in str(d).lower() for d in veille.DELIVERY_RESULTS)


def test_les_webhooks_ont_un_resultat_par_canal_sans_url(monkeypatch):
    veille.DELIVERY_RESULTS.clear()
    monkeypatch.setattr(veille, "_cibles_webhooks", lambda: [
        {"type": "slack", "url": "https://slack.example/secret"},
        {"type": "discord", "url": "https://discord.example/secret"},
    ])
    monkeypatch.setattr(veille, "_cible_utilisable", lambda cible: True)

    def detail(url, charge):
        del charge
        if "slack" in url:
            return 200, "", "delivered"
        return 0, "délai dépassé", "uncertain"

    monkeypatch.setattr(veille, "_poster_webhook_detail", detail)

    assert veille.poster_alertes("alerte") == 1

    assert veille.DELIVERY_RESULTS == [
        {"canal": "webhook:1:slack", "objet": "message", "etat": "delivered"},
        {"canal": "webhook:2:discord", "objet": "message", "etat": "uncertain"},
    ]
    assert "secret" not in str(veille.DELIVERY_RESULTS)


def test_une_livraison_partielle_ne_met_en_attente_que_le_canal_en_echec(
        tmp_path, monkeypatch):
    import json

    monkeypatch.chdir(tmp_path)
    veille.DELIVERY_RESULTS.clear()
    veille._mettre_echecs_partiels_en_attente(
        ("sujet", "html", "texte"),
        [{"canal": "email", "objet": "message", "etat": "failed"}],
        "message webhook",
        [{"canal": "webhook:1:slack", "objet": "message", "etat": "delivered"},
         {"canal": "webhook:2:discord", "objet": "message", "etat": "failed"}],
    )
    veille._mettre_echecs_partiels_en_attente(
        ("sujet", "html", "texte"),
        [{"canal": "email", "objet": "message", "etat": "failed"}],
        "message webhook",
        [{"canal": "webhook:2:discord", "objet": "message", "etat": "failed"}],
    )
    donnees = json.loads((tmp_path / veille.ALERT_OUTBOX_FILE).read_text(encoding="utf-8"))

    assert [m["canal"] for m in donnees["messages"]] == ["email", "webhook:2:discord"]
    assert all("url" not in json.dumps(m).lower() for m in donnees["messages"])
    assert all("https://" not in json.dumps(m) for m in donnees["messages"])


def test_la_relance_ne_sollicite_que_le_canal_du_message_en_attente(
        tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cibles = [
        {"type": "slack", "url": "https://exemple.invalid/slack"},
        {"type": "discord", "url": "https://exemple.invalid/discord"},
    ]
    veille._ecrire_alertes_en_attente([
        {"canal": "webhook:2:discord", "payload": {"text": "message"}}])
    veille.DELIVERY_RESULTS.clear()
    appels = []

    def faux_poster(texte, *, cibles=None):
        appels.append((texte, list(cibles or [])))
        for position, cible in cibles or []:
            veille._ajouter_livraison(f"webhook:{position}:{cible['type']}", "message",
                                      "delivered")
        return 1

    monkeypatch.setattr(veille, "poster_alertes", faux_poster)
    livres, restants = veille._retenter_alertes_en_attente({}, cibles, cibles)

    assert (livres, restants) == (1, 0)
    assert len(appels) == 1 and appels[0][0] == "message"
    assert appels[0][1][0][0] == 2
    assert veille._lire_alertes_en_attente() == []


def test_une_relance_incertaine_n_est_pas_rejouee_automatiquement(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cibles = [{"type": "slack", "url": "https://exemple.invalid/slack"}]
    veille._ecrire_alertes_en_attente([
        {"canal": "webhook:1:slack", "payload": {"text": "message"}}])
    veille.DELIVERY_RESULTS.clear()

    def faux_poster(texte, *, cibles=None):
        del texte
        for position, cible in cibles or []:
            veille._ajouter_livraison(f"webhook:{position}:{cible['type']}", "message",
                                      "uncertain")
        return 0

    monkeypatch.setattr(veille, "poster_alertes", faux_poster)

    assert veille._retenter_alertes_en_attente({}, cibles, cibles) == (0, 0)
    assert veille._lire_alertes_en_attente() == []


# --- Propriétés reproductibles ---------------------------------------------


def test_propriete_migrations_conservent_les_lignes_et_la_version(tmp_path):
    alea = random.Random(20261221)
    for essai in range(12):
        chemin = tmp_path / f"base-{essai}.db"
        _ancienne_base(chemin)
        conn = sqlite3.connect(chemin)
        try:
            for rang in range(alea.randrange(0, 8)):
                conn.execute(
                    "INSERT INTO articles (lien, vu_le, source, categorie, titre, score, "
                    "criticite, nb_cves, ransomware) VALUES (?,?,?,?,?,?,?,?,?)",
                    (f"https://example.test/{essai}/{rang}", "2026-12-20", "CERT-FR",
                     "ALERTE", f"titre {rang}", rang, "moyenne", 0, 0))
            conn.commit()
            avant_articles = conn.execute("SELECT count(*) FROM articles").fetchone()[0]
            avant_cves = conn.execute("SELECT count(*) FROM cves").fetchone()[0]
            veille.migrer_base(conn, sauvegarde=True, chemin=chemin)
            assert conn.execute("PRAGMA user_version").fetchone()[0] == veille.DB_SCHEMA_VERSION
            assert conn.execute("SELECT count(*) FROM articles").fetchone()[0] == avant_articles
            assert conn.execute("SELECT count(*) FROM cves").fetchone()[0] == avant_cves
        finally:
            conn.close()
        assert len(list(tmp_path.glob(f"base-{essai}.db.bak-v0-*"))) == 1


def test_propriete_le_resume_de_sante_compte_les_etats_sans_exception():
    alea = random.Random(2122026)
    etats = ["ok", "erreur", "cache_perime", "non_configuree", "desactivee"]
    for _essai in range(40):
        outcomes = [
            veille.SourceOutcome(
                f"S{rang}", alea.choice(etats), tentatives=alea.randrange(0, 3),
                articles=alea.randrange(0, 5), cache_age_s=alea.choice([None, 30, 7200]))
            for rang in range(alea.randrange(1, 9))
        ]
        resume = veille._resume_sante_sources(outcomes)
        tentees = sum(1 for o in outcomes if o.tentatives)
        assert f"{tentees} attempted" in resume
        assert f"{sum(1 for o in outcomes if o.etat == 'ok')} ok" in resume
        assert "None" not in resume


def test_un_refus_avant_envoi_est_certain_mais_un_timeout_reste_incertain():
    import urllib3.exceptions as u3

    cause = u3.NewConnectionError(None, "connexion refusee")
    refus = requests.exceptions.ConnectionError(cause)
    assert veille._echec_webhook_avant_envoi(refus) is True
    assert veille._echec_webhook_avant_envoi(
        requests.exceptions.ConnectTimeout("depart impossible")) is True
    assert veille._echec_webhook_avant_envoi(
        requests.exceptions.ReadTimeout("reponse perdue")) is False
    assert veille._echec_webhook_avant_envoi(
        requests.exceptions.ConnectionError(u3.ProtocolError("coupure apres envoi"))) is False


def test_une_incertitude_webhook_reste_sticky_apres_des_500(monkeypatch):
    class Reponse:
        status_code = 500
        headers = {}

        def close(self):
            pass

    appels = []

    def faux_post(*args, **kwargs):
        appels.append(1)
        if len(appels) == 1:
            raise requests.exceptions.ReadTimeout("réponse perdue")
        return Reponse()

    monkeypatch.setattr(veille.requests, "post", faux_post)
    monkeypatch.setattr(veille.time, "sleep", lambda *_: None)

    assert veille._poster_webhook_detail("https://exemple.invalid/hook", {}) == (
        0, "HTTP 500", "uncertain")
    assert len(appels) == veille._ESSAIS_WEBHOOK


def test_un_timeout_suivi_d_un_400_reste_incertain(monkeypatch):
    class Reponse:
        status_code = 400
        headers = {}

        def close(self):
            pass

    appels = []

    def faux_post(*args, **kwargs):
        appels.append(1)
        if len(appels) == 1:
            raise requests.exceptions.ReadTimeout("réponse perdue")
        return Reponse()

    monkeypatch.setattr(veille.requests, "post", faux_post)
    monkeypatch.setattr(veille.time, "sleep", lambda *_: None)

    assert veille._poster_webhook_detail("https://exemple.invalid/hook", {}) == (
        400, "", "uncertain")
    assert len(appels) == 2


def test_un_message_au_dela_du_plafond_de_file_est_signale_sans_etre_silencieux(
        tmp_path, monkeypatch, caplog):
    monkeypatch.chdir(tmp_path)
    messages = [{"canal": "email", "payload": {
        "subject": str(i), "html": "h", "text": "t"}} for i in range(veille.ALERT_OUTBOX_MAX + 1)]

    with caplog.at_level(logging.ERROR):
        veille._ecrire_alertes_en_attente(messages)

    assert len(veille._lire_alertes_en_attente()) == veille.ALERT_OUTBOX_MAX
    assert "1 message" in caplog.text
    assert "alerte" in caplog.text.lower() and "perdue" in caplog.text.lower()
