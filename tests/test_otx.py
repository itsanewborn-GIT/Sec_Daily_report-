"""AlienVault OTX : pulses communautaires optionnels, bornés, sans alerte seule."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import requests

import veille


class _Reponse:
    headers: dict[str, str] = {}

    def __init__(self, charge, code: int = 200, *, entetes=None, brut: bytes | None = None):
        self.status_code = code
        self._donnees = brut if brut is not None else json.dumps(charge).encode("utf-8")
        self.headers = dict(entetes or {})
        self.ferme = False

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)

    def iter_content(self, chunk_size=1):
        del chunk_size
        yield self._donnees

    def close(self):
        self.ferme = True


def _pulse(maintenant: datetime, identifiant: str, *, heures: float = 1,
           public=True, tlp="white", **extra) -> dict:
    modifie = (maintenant - timedelta(hours=heures)).isoformat()
    pulse = {
        "id": identifiant, "name": f"Pulse {identifiant[-4:]}",
        "description": "Description publique du pulse.",
        "author_name": "Example Researcher", "modified": modifie,
        "created": modifie, "public": public, "TLP": tlp,
        "indicators": [{"type": "domain", "indicator": "example.test"}],
        "malware_families": ["ExampleFamily"], "tags": ["example"],
        "attack_ids": ["T1234"], "targeted_countries": ["France"],
    }
    pulse.update(extra)
    return pulse


def _poser(monkeypatch, reponse):
    captures: dict = {}

    def faux_get(session, url, **options):
        del session
        captures.update({"url": url, **options})
        return reponse

    monkeypatch.setattr(veille, "_get_publique", faux_get)
    return captures


def test_otx_sans_cle_est_inactif_et_declare_prudent(monkeypatch):
    monkeypatch.setattr(veille, "SECRETS_RECUS", {})
    monkeypatch.delenv("OTX_API_KEY", raising=False)
    appels = []
    monkeypatch.setattr(veille, "_get_publique",
                        lambda *a, **k: appels.append((a, k)))
    articles, erreur = veille.collect_otx_pulses(
        object(), datetime.now(timezone.utc) - timedelta(hours=8))
    assert articles == [] and erreur is None and appels == []
    assert veille._collecteur_configure(veille.SOURCE_OTX) is False
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"OTX_API_KEY": "otx-cle-test"})
    assert veille._collecteur_configure(veille.SOURCE_OTX) is True
    assert veille.SOURCE_WEIGHTS[veille.SOURCE_OTX] == 1
    assert veille.SOURCE_LINKS[veille.SOURCE_OTX] == "https://otx.alienvault.com/"
    assert veille.SOURCE_OTX in veille.EXTRA_SOURCE_NAMES
    assert veille.SOURCE_OTX not in veille.SOURCES_REVENDICATION_SEULES
    assert veille.SOURCE_OTX in veille.SOURCES_SANS_ALERTE_SEULE
    assert any(nom == veille.SOURCE_OTX for nom, _ in veille.COLLECTEURS)


def test_otx_lit_les_pulses_publics_white_ou_clear_et_ecarte_le_reste(monkeypatch, caplog):
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"OTX_API_KEY": "otx-cle-test"})
    maintenant = datetime.now(timezone.utc)
    since = maintenant - timedelta(hours=8)
    premier = _pulse(maintenant, "a" * 24, heures=1,
                     indicators=[{"type": "domain"}] * 3)
    second = _pulse(maintenant, "b" * 24, heures=2, tlp=None,
                    public=True, more_indicators=True,
                    indicators=[{"type": "IPv4"}])
    second["tlp"] = "clear"
    prive = _pulse(maintenant, "c" * 24, public=False)
    amber = _pulse(maintenant, "d" * 24, tlp="amber")
    vieux = _pulse(maintenant, "e" * 24, heures=30)
    futur = _pulse(maintenant, "f" * 24, heures=-1)
    identifiant_invalide = _pulse(maintenant, "pas-un-identifiant")
    date_invalide = _pulse(maintenant, "1" * 24, modified="date invalide")
    reponse = _Reponse({"count": 8, "results": [
        premier, second, prive, amber, vieux, futur, identifiant_invalide,
        date_invalide, "pas un objet",
    ]})
    captures = _poser(monkeypatch, reponse)
    articles, erreur = veille.collect_otx_pulses(object(), since, set())
    assert erreur is None and len(articles) == 2
    # La requête : GET public HTTPS par le helper, sans redirection, clé en en-tête seulement.
    assert captures["url"] == "https://otx.alienvault.com/api/v1/pulses/activity"
    assert captures["https_seulement"] is True
    assert captures["refuser_redirections"] is True
    assert captures["headers"]["X-OTX-API-KEY"] == "otx-cle-test"
    assert "Auth-Key" not in captures["headers"]
    assert captures["params"]["limit"] == "20" and captures["params"]["page"] == "1"
    assert captures["params"]["modified_since"] == since.isoformat(timespec="seconds")
    assert "otx-cle-test" not in str(captures["params"])
    assert captures["stream"] is True and captures["timeout"] == veille.TIMEOUT
    assert reponse.ferme
    premier_article, second_article = articles
    assert premier_article.source == veille.SOURCE_OTX
    assert premier_article.category == veille.INTEL
    assert premier_article.title == "Pulse aaaa"
    assert premier_article.link == "https://otx.alienvault.com/pulse/" + "a" * 24
    assert premier_article.score == veille.SOURCE_WEIGHTS[veille.SOURCE_OTX] == 1
    assert premier_article.volume == 3 and second_article.volume == 1
    assert premier_article.signaux_texte == {} and premier_article.stack == ()
    assert premier_article.cves == () and premier_article.ttps == ()
    assert premier_article.actors == () and premier_article.countries == ()
    assert "unverified" in premier_article.detail and "not proof of compromise" in premier_article.detail
    assert "Indicators returned: 3." in premier_article.detail
    assert "Families claimed: ExampleFamily." in premier_article.detail
    assert "truncated by OTX" in second_article.detail
    assert "otx-cle-test" not in premier_article.detail
    assert not caplog.text

    # Un pulse déjà vu n'est pas réémis ; l'alerte, elle, ne le sélectionne jamais.
    deja = {premier_article.link}
    articles2, erreur2 = veille.collect_otx_pulses(object(), since, deja)
    assert erreur2 is None and [a.link for a in articles2] == [second_article.link]
    for article in (premier_article, second_article):
        article.score = 99
        article.cves = ("CVE-2026-12345",)
        article.stack = ("Box",)
    groups = {veille.SOURCE_OTX: [premier_article, second_article]}
    assert veille.preselect(groups, set()) == {}
    assert veille.choose_alerts(groups, set()) == []


def test_otx_borne_et_masque_les_textes_tiers_avant_troncature(monkeypatch, caplog):
    jeton = "OtxCle-" + "Z" * 16
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"OTX_API_KEY": jeton})
    maintenant = datetime.now(timezone.utc)
    pulse = _pulse(maintenant, "a" * 24)
    pulse.update({
        "name": f"<b>Campagne</b> {jeton} " + "mot " * 200,
        "description": f"<script>alerte</script> {jeton} " + "texte " * 400,
        "author_name": f"Auteur {jeton} " + "x" * 200,
        "malware_families": [f"Famille-{jeton}", ["pas", "un", "texte"]],
    })
    _poser(monkeypatch, _Reponse({"results": [pulse]}))
    articles, erreur = veille.collect_otx_pulses(object(), maintenant - timedelta(hours=8), set())
    assert erreur is None and len(articles) == 1
    article = articles[0]
    assert len(article.title) <= 300 and len(article.detail) <= 1200
    assert jeton not in article.title and jeton not in article.detail
    assert "<" not in article.title and "<script>" not in article.detail
    assert "[masque]" in article.title and "[masque]" in article.detail
    assert jeton not in caplog.text


def test_otx_refuse_les_redirections_les_erreurs_http_et_les_formats_inattendus(monkeypatch, caplog):
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"OTX_API_KEY": "otx-cle-test"})
    maintenant = datetime.now(timezone.utc)
    since = maintenant - timedelta(hours=8)
    for code in (301, 302, 403, 429, 500):
        reponse = _Reponse({}, code, entetes={"Location": "https://example.test/vol"})
        _poser(monkeypatch, reponse)
        articles, erreur = veille.collect_otx_pulses(object(), since)
        assert articles == [] and erreur == f"AlienVault OTX: HTTP {code}", (code, erreur)
        assert reponse.ferme and "otx-cle-test" not in str(erreur)
    for charge in ("pas un objet", {"results": "pas une liste"}, {"results": []}):
        _poser(monkeypatch, _Reponse(charge))
        articles, erreur = veille.collect_otx_pulses(object(), since)
        if isinstance(charge, dict) and charge == {"results": []}:
            assert articles == [] and erreur is None
        else:
            assert articles == [] and erreur == "AlienVault OTX: format inattendu"
    assert "otx-cle-test" not in caplog.text


def test_otx_refuse_un_corps_au_dela_du_plafond_et_accepte_l_echelle_mesuree(monkeypatch):
    monkeypatch.setattr(veille, "SECRETS_RECUS", {"OTX_API_KEY": "otx-cle-test"})
    maintenant = datetime.now(timezone.utc)
    since = maintenant - timedelta(hours=8)
    # Mesure réelle du 23 décembre 2026 : 36 280 octets pour 6 pulses (limit=20, 24 h).
    # On dépasse cette mesure sans approcher le plafond de 2 000 000 d'octets.
    pulses = []
    for i in range(6):
        pulse = _pulse(maintenant, f"{i:024x}", heures=1)
        pulse["indicators"] = [{"type": "domain", "indicator": f"h{i}.example.test"}] * 220
        pulses.append(pulse)
    charge = json.dumps({"count": 6, "results": pulses}).encode("utf-8")
    assert 36_000 <= len(charge) < veille.OTX_MAX_RESPONSE
    reponse = _Reponse(None, brut=charge)
    _poser(monkeypatch, reponse)
    articles, erreur = veille.collect_otx_pulses(object(), since, set())
    assert erreur is None and len(articles) == 6 and reponse.ferme
    assert len(veille.collect_otx_pulses.__doc__) and "36 280" in veille.collect_otx_pulses.__doc__

    trop_gros = _Reponse({}, brut=b'{"results":["' + b"x" * veille.OTX_MAX_RESPONSE + b'"]}')
    _poser(monkeypatch, trop_gros)
    articles, erreur = veille.collect_otx_pulses(object(), since, set())
    assert articles == [] and erreur == "AlienVault OTX: flux illisible"
    assert trop_gros.ferme


def test_otx_refuser_redirections_renvoie_la_reponse_sans_second_appel(monkeypatch):
    class Session:
        def __init__(self):
            self.appels = []

        def get(self, url, **options):
            self.appels.append((url, options))
            return _Reponse({}, 302, entetes={"Location": "https://example.test/vol"})

    session = Session()
    monkeypatch.setattr(veille, "_proxy_actif", lambda session, url: None)
    monkeypatch.setattr(veille, "_adresses_publiques",
                        lambda hote, proxy_autorise=False: (True, ("93.184.216.34",)))
    reponse = veille._get_publique(
        session, "https://otx.alienvault.com/api/v1/pulses/activity",
        https_seulement=True, refuser_redirections=True,
        headers={"X-OTX-API-KEY": "otx-cle-test"})
    assert reponse.status_code == 302
    assert len(session.appels) == 1
    url, options = session.appels[0]
    assert url.endswith("/pulses/activity")
    assert options["allow_redirects"] is False
    assert options["headers"]["X-OTX-API-KEY"] == "otx-cle-test"


def test_otx_ecarte_un_identifiant_qui_reflete_la_cle_avant_tout_rendu(monkeypatch):
    maintenant = datetime.now(timezone.utc)
    since = maintenant - timedelta(hours=8)
    for jeton, identifiant in (("ab" * 32, "ab" * 12), ("abcdef12", "abcdef12" + "0" * 16)):
        monkeypatch.setattr(veille, "SECRETS_RECUS", {"OTX_API_KEY": jeton})
        reflet = _pulse(maintenant, identifiant)
        valide = _pulse(maintenant, "cd" * 12)
        _poser(monkeypatch, _Reponse({"results": [reflet, valide]}))
        articles, erreur = veille.collect_otx_pulses(object(), since, set())
        assert erreur is None and [a.link for a in articles] == [
            "https://otx.alienvault.com/pulse/" + "cd" * 12]
        groupes = {veille.SOURCE_OTX: articles}
        html = veille.render_html(groupes, [], max_articles=100)
        texte = veille.render_text(groupes, [], max_articles=100)
        if isinstance(html, tuple):
            html = html[0]
        if isinstance(texte, tuple):
            texte = texte[0]
        assert jeton not in str(html) and jeton not in str(texte)
        assert identifiant not in str(html) and identifiant not in str(texte)
