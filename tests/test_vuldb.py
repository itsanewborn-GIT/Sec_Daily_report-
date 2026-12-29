"""VulDB RSS optionnel : CVE critiques, mémoire horaire bornée, attribution, zéro alerte."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

import requests

import veille


class _Reponse:
    headers: dict[str, str] = {}

    def __init__(self, donnees: bytes, code: int = 200):
        self.status_code = code
        self._donnees = donnees
        self.ferme = False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._donnees

    def close(self):
        self.ferme = True


def _rss(items: list[tuple[str, str, datetime, str]]) -> bytes:
    corps = []
    for identifiant, titre, quand, risk in items:
        lien = f"https://vuldb.com/vuln/{identifiant}"
        description = ("Slack Desktop &amp; remote code execution." if "Slack" in titre
                       else "A WordPress path traversal issue.")
        corps.append(
            f"<item><title>{titre}</title><link>{lien}</link>"
            f"<guid isPermaLink=\"true\">{lien}</guid>"
            f"<pubDate>{format_datetime(quand)}</pubDate>"
            f"<description><![CDATA[<p>{description}</p>]]></description>"
            f"<category><![CDATA[Risk: {risk}]]></category>"
            "<category><![CDATA[Exploit: No]]></category></item>")
    return ("<?xml version=\"1.0\" encoding=\"utf-8\"?>"
            "<rss version=\"2.0\"><channel><title>VulDB Recent Entries</title>"
            + "".join(corps) + "</channel></rss>").encode("utf-8")


def _poser(monkeypatch, charge: bytes, code: int = 200):
    captures: dict = {}

    def faux_get(session, url, **options):
        del session
        captures.update({"url": url, **options})
        return _Reponse(charge, code)

    monkeypatch.setattr(veille, "_get_publique", faux_get)
    return captures


def _configurer(monkeypatch, tmp_path, *, active=True, stack_only=False):
    monkeypatch.setattr(veille, "VULDB_RSS_ENABLED", active)
    monkeypatch.setattr(veille, "VULDB_STACK_ONLY", stack_only)
    monkeypatch.setattr(veille, "VULDB_STATE_FILE", str(tmp_path / "vuldb_seen.json"))
    monkeypatch.setattr(veille, "ALERT_MODE", False)


def test_vuldb_est_optionnel_sans_cle_et_ne_fait_aucun_appel_si_desactive(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path, active=False)
    appels = []
    monkeypatch.setattr(veille, "_get_publique", lambda *a, **k: appels.append((a, k)))
    articles, erreur = veille.collect_vuldb_critical(
        object(), datetime.now(timezone.utc) - timedelta(hours=8))
    assert articles == [] and erreur is None and appels == []
    assert veille._collecteur_configure(veille.SOURCE_VULDB) is False
    assert veille.SOURCE_VULDB in veille.EXTRA_SOURCE_NAMES
    assert any(nom == veille.SOURCE_VULDB for nom, _ in veille.COLLECTEURS)
    assert veille.SOURCE_WEIGHTS[veille.SOURCE_VULDB] == 1
    assert veille.SOURCE_LINKS[veille.SOURCE_VULDB] == "https://vuldb.com/"
    assert "CC BY-NC-SA 4.0" in veille.SOURCE_VULDB
    assert veille.SOURCE_VULDB in veille.SOURCES_SANS_ALERTE_SEULE
    assert not (tmp_path / "vuldb_seen.json").exists()


def test_vuldb_garde_seulement_les_cve_critical_recentes_et_les_attribue(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path)
    maintenant = datetime.now(timezone.utc)
    charge = _rss([
        ("464534", "CVE-2026-11111 | Slack Desktop remote code execution", maintenant - timedelta(hours=1), "critical"),
        ("464535", "CVE-2026-22222 | WordPress plugin cross site scripting", maintenant - timedelta(hours=2), "problematic"),
        ("464536", "CVE-2026-33333 | Slack moderate issue", maintenant - timedelta(hours=2), "moderate"),
        ("464537", "not a CVE | Slack no identifier", maintenant - timedelta(hours=2), "critical"),
        ("464538", "CVE-2026-44444 | Slack old critical", maintenant - timedelta(hours=80), "critical"),
        ("464539", "CVE-2026-55555 | Slack future critical", maintenant + timedelta(hours=2), "critical"),
    ])
    captures = _poser(monkeypatch, charge)
    articles, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert erreur is None and len(articles) == 1
    assert captures["url"] == "https://vuldb.com/rss/recent"
    assert captures["https_seulement"] is True and captures["stream"] is True
    assert captures["timeout"] == veille.TIMEOUT
    assert captures["headers"]["Accept"] == veille._FEED_ACCEPT
    assert captures["headers"]["User-Agent"] == veille.FEED_READER_UA

    article = articles[0]
    assert article.source == veille.SOURCE_VULDB
    assert "CC BY-NC-SA 4.0" in article.source
    assert article.title.startswith("CVE-2026-11111 | Slack Desktop")
    assert article.link == "https://vuldb.com/vuln/464534"
    assert article.cves == ("CVE-2026-11111",)
    assert article.score == 1 and article.signaux_texte == {} and article.actors == ()
    assert "Slack" in article.stack
    assert "Slack Desktop & remote code execution." in article.detail
    assert "VulDB risk: critical." in article.detail
    assert "<p>" not in article.detail
    assert article.source in veille.SOURCES_SANS_ALERTE_SEULE
    # Même à score artificiellement élevé, cette source ne peut pas déclencher d'alerte.
    article.score = 99
    groupes = {article.source: [article]}
    assert veille.preselect(groupes, set()) == {}
    assert veille.choose_alerts(groupes, set()) == []

    etat = json.loads((tmp_path / "vuldb_seen.json").read_text(encoding="utf-8"))
    assert etat["version"] == veille.VULDB_STATE_VERSION == 1
    assert len(etat["entries"]) == 1
    assert etat["entries"][0]["lien"] == article.link
    assert etat["entries"][0]["resume"] == "Slack Desktop & remote code execution."
    assert etat["entries"][0]["cves"] == ["CVE-2026-11111"]


def test_vuldb_memoire_horaire_deduplique_et_alimente_le_rapport_quotidien(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path)
    maintenant = datetime.now(timezone.utc)
    a = ("464534", "CVE-2026-11111 | Slack Desktop remote code execution", maintenant - timedelta(hours=2), "critical")
    b = ("464540", "CVE-2026-66666 | Slack Admin path traversal", maintenant - timedelta(minutes=10), "critical")
    _poser(monkeypatch, _rss([a]))
    monkeypatch.setattr(veille, "ALERT_MODE", True)
    premier, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert erreur is None and [x.cves for x in premier] == [("CVE-2026-11111",)]
    encore, _ = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert encore == []  # le même flux ne réémet pas ce qui est déjà dans la mémoire

    monkeypatch.setattr(veille, "ALERT_MODE", False)
    quotidien, _ = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=27), set())
    assert [x.cves for x in quotidien] == [("CVE-2026-11111",)]
    deja, _ = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=27), { quotidien[0].link })
    assert deja == []

    _poser(monkeypatch, _rss([a, b]))
    monkeypatch.setattr(veille, "ALERT_MODE", True)
    nouveau, _ = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert [x.cves for x in nouveau] == [("CVE-2026-66666",)]
    monkeypatch.setattr(veille, "ALERT_MODE", False)
    tous, _ = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=27), set())
    assert [x.cves for x in tous] == [("CVE-2026-66666",), ("CVE-2026-11111",)]
    etat = json.loads((tmp_path / "vuldb_seen.json").read_text(encoding="utf-8"))
    assert len(etat["entries"]) == 2


def test_vuldb_filtre_stack_optionnel_sans_perdre_les_entrees_vues(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path, stack_only=True)
    maintenant = datetime.now(timezone.utc)
    charge = _rss([
        ("464534", "CVE-2026-11111 | Slack Desktop remote code execution", maintenant - timedelta(hours=1), "critical"),
        ("464540", "CVE-2026-66666 | WordPress plugin path traversal", maintenant - timedelta(minutes=30), "critical"),
    ])
    _poser(monkeypatch, charge)
    articles, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert erreur is None and [a.cves for a in articles] == [("CVE-2026-11111",)]
    etat = json.loads((tmp_path / "vuldb_seen.json").read_text(encoding="utf-8"))
    assert {x["lien"] for x in etat["entries"]} == {
        "https://vuldb.com/vuln/464534", "https://vuldb.com/vuln/464540"}
    # Le cache contient les deux ; désactiver le filtre les rend au rapport au passage suivant.
    monkeypatch.setattr(veille, "VULDB_STACK_ONLY", False)
    tous, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert erreur is None and {a.cves[0] for a in tous} == {"CVE-2026-11111", "CVE-2026-66666"}


def test_vuldb_plafonne_le_corps_et_signale_les_pannes_sans_ecrire(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path)
    maintenant = datetime.now(timezone.utc)
    since = maintenant - timedelta(hours=8)
    for reponse, attendu in [(_Reponse(b"", 503), "VulDB (CC BY-NC-SA 4.0): HTTP 503"),
                             (_Reponse(b"x" * (veille.VULDB_MAX_RESPONSE + 1)), "VulDB (CC BY-NC-SA 4.0): flux illisible"),
                             (_Reponse(b"<html>challenge</html>"), "VulDB (CC BY-NC-SA 4.0): flux illisible")]:
        monkeypatch.setattr(veille, "_get_publique", lambda *a, _r=reponse, **k: _r)
        articles, erreur = veille.collect_vuldb_critical(object(), since, set())
        assert articles == [] and erreur == attendu, (erreur, attendu)
    assert not (tmp_path / "vuldb_seen.json").exists()
    assert veille.VULDB_MAX_RESPONSE > 131_846


def test_vuldb_etat_borne_purge_les_vieux_et_supporte_un_fichier_corrompu(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path)
    maintenant = datetime.now(timezone.utc)
    chemin = tmp_path / "vuldb_seen.json"
    chemin.write_text("{pas du json", encoding="utf-8")
    monkeypatch.setattr(veille, "VULDB_STATE_MAX", 2)
    items = [
        (str(464500 + i), f"CVE-2026-{70000 + i} | Slack issue {i}",
         maintenant - timedelta(hours=i + 1), "critical") for i in range(3)
    ]
    _poser(monkeypatch, _rss(items))
    articles, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert erreur is None and len(articles) == 2
    etat = json.loads(chemin.read_text(encoding="utf-8"))
    assert len(etat["entries"]) == 2
    assert {x["cves"][0] for x in etat["entries"]} == {"CVE-2026-70000", "CVE-2026-70001"}


def test_le_mode_vuldb_dedie_sonde_sans_courriel_et_sans_config_smtp(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path, active=True)
    import contextlib

    @contextlib.contextmanager
    def verrou_libre():
        yield

    appels = []
    monkeypatch.setattr(veille, "verrou_etat", verrou_libre)
    monkeypatch.setattr(veille, "charger_perimetre", lambda: None)
    def nouvelle_session():
        return object()

    monkeypatch.setattr(veille, "create_session", nouvelle_session)
    monkeypatch.setattr(veille, "demarrer_budget", lambda: None)
    monkeypatch.setattr(veille, "validate_config", lambda **k: (_ for _ in ()).throw(AssertionError("SMTP")))
    monkeypatch.setattr(veille, "send_email", lambda *a, **k: (_ for _ in ()).throw(AssertionError("courriel")))
    monkeypatch.setattr(veille, "collect_vuldb_critical",
                        lambda session, since, seen: (appels.append((since, seen)), ([], None))[1])
    monkeypatch.setattr(veille, "RUN_EVENT_FILE", "")
    assert veille.main_vuldb() == 0
    assert len(appels) == 1 and appels[0][1] == set()
    assert veille._EVENEMENT_RUN["mode"] == "vuldb"
    assert veille._EVENEMENT_RUN["status"] == "noop"
    assert veille._EVENEMENT_RUN["reason"] == "vuldb_polled"
    assert veille._EVENEMENT_RUN["deliveries"] == []


def test_le_mode_vuldb_desactive_ne_sonde_rien(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path, active=False)
    import contextlib

    @contextlib.contextmanager
    def verrou_libre():
        yield

    monkeypatch.setattr(veille, "verrou_etat", verrou_libre)
    monkeypatch.setattr(veille, "_evenement_debut", lambda mode: veille._EVENEMENT_RUN.update({"mode": mode}))
    monkeypatch.setattr(veille, "_evenement_finaliser", lambda code: None)
    monkeypatch.setattr(veille, "create_session", lambda: (_ for _ in ()).throw(AssertionError("réseau")))
    assert veille.main_vuldb() == 0
    assert veille._EVENEMENT_RUN["reason"] == "vuldb_disabled"
    assert veille._EVENEMENT_RUN["status"] == "noop"


def test_vuldb_ne_masque_jamais_un_article_plus_fort_du_meme_cve(monkeypatch, tmp_path):
    """Régression revue B1 : la source exclue des alertes ne peut pas être le représentant."""
    _configurer(monkeypatch, tmp_path)
    maintenant = datetime.now(timezone.utc)
    _poser(monkeypatch, _rss([
        ("464534", "CVE-2026-77777 | Slack Desktop remote code execution",
         maintenant - timedelta(hours=1), "critical"),
    ]))
    vuldb, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=8), set())
    assert erreur is None and len(vuldb) == 1
    vuldb = vuldb[0]
    for source, score, lien in (
        (veille.SOURCE_NVD, 25, "https://nvd.nist.gov/vuln/detail/CVE-2026-77777"),
        ("The Hacker News", 25, "https://example.test/slack-critical"),
    ):
        fort = veille.Article(
            source=source, title="CVE-2026-77777 detail complet", link=lien,
            date=maintenant - timedelta(minutes=30), score=score,
            severity=veille.severity_badge(score),
            cves=("CVE-2026-77777",), detail="Contexte du fournisseur.")
        # VulDB arrive avant dans les résultats, comme dans la table des collecteurs.
        groupes, liens = veille.group_articles([([vuldb], None), ([fort], None)])
        assert list(groupes) == [source]
        conserve = groupes[source][0]
        assert conserve is fort and conserve.score == score
        assert ("VulDB (CC BY-NC-SA 4.0)", vuldb.link) in conserve.also_covered
        assert vuldb.link in liens and fort.link in liens
        assert veille.choose_alerts(groupes, set()) == [fort]
        assert source not in veille.SOURCES_SANS_ALERTE_SEULE


def test_l_apercu_copie_le_cache_vuldb(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / veille.VULDB_STATE_FILE).write_text(
        '{"version": 1, "entries": []}', encoding="utf-8")
    with veille._preview_state():
        assert Path(veille.VULDB_STATE_FILE).exists()


def test_vuldb_en_panne_relit_le_cache_accumule_et_garde_l_erreur(monkeypatch, tmp_path):
    _configurer(monkeypatch, tmp_path)
    maintenant = datetime.now(timezone.utc)
    _poser(monkeypatch, _rss([
        ("464534", "CVE-2026-11111 | Slack Desktop remote code execution",
         maintenant - timedelta(hours=2), "critical"),
    ]))
    premier, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=27), set())
    assert erreur is None and len(premier) == 1
    memoire = (tmp_path / "vuldb_seen.json").read_bytes()

    _poser(monkeypatch, b"", 503)
    articles, erreur = veille.collect_vuldb_critical(
        object(), maintenant - timedelta(hours=27), set())
    assert erreur == "VulDB (CC BY-NC-SA 4.0): HTTP 503"
    assert [a.cves for a in articles] == [("CVE-2026-11111",)]
    assert (tmp_path / "vuldb_seen.json").read_bytes() == memoire
