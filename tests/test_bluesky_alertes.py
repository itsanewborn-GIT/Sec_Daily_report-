"""Canal d'alerte Bluesky : message borne, cle deterministe et livraison."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import requests

import veille


class _Reponse:
    def __init__(self, statut: int, donnees):
        self.status_code = statut
        self.content = (donnees if isinstance(donnees, bytes)
                        else json.dumps(donnees).encode("utf-8"))
        self.ferme = False

    def close(self):
        self.ferme = True


def _article(cve="CVE-2026-12345", titre="CVE-2026-12345: Exemple critique",
             source="CERT-FR", score=18, orca=False):
    infos = {}
    if orca:
        infos = {
            "id": "2026-12-21-exemple", "kind": "incident", "severity": "critical",
            "confidence": "A", "version": "1.0", "commit": "abcdef1234567890",
            "sources": [{"url": "https://example.test/preuve", "label": "Source primaire"}],
        }
    return veille.Article(
        source="Orca AI Incident Archive" if orca else source,
        title=titre, link="https://example.test/avis",
        date=datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc),
        detail="Resume de test.", category=veille.ALERTS, score=score,
        severity="critical", cves=(cve,), tags="⚔️ SSVC:active", cvss=9.8, orca=infos,
    )


def _faux(monkeypatch, *, get_statut=400, get_donnees=None, put_statut=200,
          put_exception=False):
    appels = []

    def poster(url, **options):
        appels.append(("POST", url, options))
        if url.endswith("createSession"):
            return _Reponse(200, {"did": "did:plc:test", "accessJwt": "jeton-test"})
        if url.endswith("putRecord"):
            if put_exception:
                raise requests.exceptions.ConnectionError("panne")
            return _Reponse(put_statut, {"uri": "at://did:plc:test/app.bsky.feed.post/x",
                                         "cid": "bafy-test"})
        raise AssertionError(url)

    def obtenir(url, **options):
        appels.append(("GET", url, options))
        if get_donnees is not None:
            return _Reponse(get_statut, get_donnees)
        return _Reponse(get_statut, {"error": "RecordNotFound"})

    monkeypatch.setattr(veille.requests, "post", poster)
    monkeypatch.setattr(veille.requests, "get", obtenir)
    return appels


def test_la_cle_tid_est_deterministe_et_valide():
    texte = "🚨 New #Cybersecurity alerts\n- CVE-2026-12345: Exemple"
    cle = veille._bluesky_rkey(texte)
    assert cle == veille._bluesky_rkey(texte)
    assert len(cle) == 13
    assert set(cle) <= set("234567abcdefghijklmnopqrstuvwxyz")
    assert cle != veille._bluesky_rkey(texte + " bis")


def test_le_message_bluesky_tient_sous_300_graphemes_et_garde_le_gabarit():
    articles = [
        _article("CVE-2026-10001", "CVE-2026-10001: " + "Produit tres long " * 20),
        _article("CVE-2026-10002", "CVE-2026-10002: Autre produit " * 10),
        _article("CVE-2026-10003", "CVE-2026-10003: Troisieme " * 10),
    ]
    message = veille.message_alerte_bluesky(articles, reste=2)
    assert message.startswith(veille.ENTETE_ALERTES + "\n")
    assert "Details: " in message
    assert "#cybersecurity" not in message.splitlines()[-1]
    assert veille._partage_longueur_bluesky(message) <= veille.PARTAGE_LIMITE_BLUESKY
    assert len(message.encode("utf-8")) <= 3000


def test_le_message_bluesky_orca_garde_l_attribution_et_la_limite():
    article = _article(titre="Incident IA " * 40, orca=True)
    message = veille.message_alerte_bluesky_orca([article], reste=1)
    assert message.startswith("🚨 New AI security alerts\n")
    assert f"Source: Orca AI Incident Archive ({veille.ORCA_LICENSE})" in message
    assert veille._partage_longueur_bluesky(message) <= veille.PARTAGE_LIMITE_BLUESKY


def test_la_cible_bluesky_exige_identifiant_et_mot_de_passe():
    assert veille._cible_utilisable(
        {"type": "bluesky", "identifier": "@compte.example",
         "password": "mot-de-passe-application"})
    assert veille._cible_utilisable(
        {"type": "bluesky", "identifier": "did:plc:test", "password": "x"})
    assert not veille._cible_utilisable(
        {"type": "bluesky", "identifier": "", "password": "x"})
    assert not veille._cible_utilisable(
        {"type": "bluesky", "identifier": "@x.bsky.social", "password": ""})
    assert not veille._cible_utilisable(
        {"type": "bluesky", "identifier": "pas un identifiant", "password": "x"})
    assert veille._cible_utilisable(
        {"type": "bluesky", "identifier": "@compte.example", "password": " abcd "})
    assert not veille._cible_utilisable(
        {"type": "bluesky", "identifier": "@compte.example", "password": "ab cd"})


def test_le_mot_de_passe_bluesky_est_normalise_comme_dans_l_application(monkeypatch):
    appels = _faux(monkeypatch)
    veille._poster_bluesky_detail("@compte.example", " abcd ", "texte")
    assert appels[0][2]["json"]["password"] == "abcd"
    assert appels[0][2]["json"]["identifier"] == "compte.example"


def test_le_compteur_bluesky_est_conservateur_pour_les_graphemes_etendus():
    assert veille._partage_longueur_bluesky("👨‍👩‍👧‍👦") >= 2
    assert veille._partage_longueur_bluesky("🇫🇷") == 2
    assert veille._partage_longueur_bluesky("éàçù") == 4


def test_un_gabarit_minimal_trop_long_rend_none_sans_lever():
    assert veille._message_alerte_bluesky_borne(
        "H" * 400, [], 0, "https://is.gd/test") is None


def test_une_alerte_bluesky_publie_le_texte_borne_et_n_expose_pas_le_secret(
        monkeypatch, caplog):
    identifiant = "@compte.example"
    secret = "mot-de-passe-application-secret"
    cibles = [(1, {"type": "bluesky", "identifier": identifiant, "password": secret})]
    vus = []

    def faux(identifiant_recu, secret_recu, texte_recu):
        vus.append((identifiant_recu, secret_recu, texte_recu))
        return 200, "", "delivered"

    monkeypatch.setattr(veille, "_poster_bluesky_detail", faux)
    veille.DELIVERY_RESULTS.clear()
    assert veille.poster_alertes("texte x", cibles=cibles,
                                 texte_bluesky="texte bluesky") == 1
    assert vus == [(identifiant, secret, "texte bluesky")]
    assert veille.DELIVERY_RESULTS == [
        {"canal": "webhook:1:bluesky", "objet": "message", "etat": "delivered"}]
    assert secret not in caplog.text


def test_une_cible_bluesky_incomplete_est_ignoree_sans_reseau(monkeypatch):
    def interdit(*args, **kwargs):  # pragma: no cover
        raise AssertionError("aucun appel reseau ne doit partir")

    monkeypatch.setattr(veille, "_poster_bluesky_detail", interdit)
    veille.DELIVERY_RESULTS.clear()
    assert veille.poster_alertes(
        "texte", cibles=[(1, {"type": "bluesky", "identifier": "", "password": ""})]) == 0
    assert veille.DELIVERY_RESULTS == [
        {"canal": "webhook:1:bluesky", "objet": "message", "etat": "skipped"}]


def test_publier_bluesky_cree_session_puis_enregistrement(monkeypatch):
    appels = _faux(monkeypatch)
    texte = "🚨 New #Cybersecurity alerts\n- CVE-2026-12345: Exemple\nDetails: https://is.gd/test"
    code, raison, etat = veille._poster_bluesky_detail(
        "@compte.example", "mot-de-passe-app", texte)
    assert (code, raison, etat) == (200, "", "delivered")
    assert [appel[0] for appel in appels] == ["POST", "GET", "POST"]
    assert appels[0][1].endswith("/com.atproto.server.createSession")
    assert appels[0][2]["json"]["identifier"] == "compte.example"
    assert appels[1][2]["params"]["rkey"] == veille._bluesky_rkey(texte)
    enregistrement = appels[2][2]["json"]
    assert enregistrement["rkey"] == veille._bluesky_rkey(texte)
    assert enregistrement["record"]["text"] == texte
    assert enregistrement["record"]["facets"]
    assert "jeton-test" in appels[1][2]["headers"]["Authorization"]


def test_un_enregistrement_deja_present_au_meme_texte_ne_republie_pas(monkeypatch):
    texte = "🚨 New #Cybersecurity alerts\nDetails: https://is.gd/test"
    appels = _faux(monkeypatch, get_statut=200,
                   get_donnees={"uri": "at://x", "cid": "bafy",
                                "value": {"text": texte}})
    code, _, etat = veille._poster_bluesky_detail("@x.bsky.social", "pw", texte)
    assert (code, etat) == (200, "delivered")
    assert [appel[0] for appel in appels] == ["POST", "GET"]


def test_un_enregistrement_existant_avec_un_autre_texte_n_est_pas_ecrase(monkeypatch):
    texte = "🚨 New #Cybersecurity alerts\nDetails: https://is.gd/test"
    appels = _faux(monkeypatch, get_statut=200,
                   get_donnees={"uri": "at://x", "cid": "bafy",
                                "value": {"text": "un autre texte"}})
    code, raison, etat = veille._poster_bluesky_detail("@x.bsky.social", "pw", texte)
    assert code == 0 and etat == "failed"
    assert "autre texte" in raison
    assert [appel[0] for appel in appels] == ["POST", "GET"]


def test_une_panne_apres_envoi_du_post_reste_incertaine(monkeypatch):
    texte = "🚨 New #Cybersecurity alerts\nDetails: https://is.gd/test"
    _faux(monkeypatch, put_exception=True)
    code, _, etat = veille._poster_bluesky_detail("@x.bsky.social", "pw", texte)
    assert code == 0 and etat == "uncertain"


def test_un_texte_trop_long_est_refuse_avant_tout_reseau(monkeypatch):
    def interdit(*args, **kwargs):  # pragma: no cover
        raise AssertionError("aucun appel reseau ne doit partir")

    monkeypatch.setattr(veille.requests, "post", interdit)
    code, raison, etat = veille._poster_bluesky_detail("@x.bsky.social", "pw", "a" * 301)
    assert code == 0 and etat == "failed" and "trop long" in raison


def test_le_texte_bluesky_borne_survit_a_la_file_de_relance(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    veille.DELIVERY_RESULTS.clear()
    veille._mettre_echecs_partiels_en_attente(
        None, [], "texte x",
        [{"canal": "webhook:1:bluesky", "objet": "message", "etat": "failed"}],
        texte_bluesky="texte bluesky")
    assert veille._lire_alertes_en_attente() == [{
        "canal": "webhook:1:bluesky",
        "payload": {"text": "texte x", "texte_bluesky": "texte bluesky"}}]
    cibles = [{"type": "bluesky", "identifier": "@x.bsky.social", "password": "pw"}]
    appels = []

    def faux_poster(texte, *, cibles=None, texte_bluesky=None):
        appels.append((texte, texte_bluesky))
        veille._ajouter_livraison("webhook:1:bluesky", "message", "delivered")
        return 1

    monkeypatch.setattr(veille, "poster_alertes", faux_poster)
    assert veille._retenter_alertes_en_attente({}, cibles, cibles) == (1, 0)
    assert appels == [("texte x", "texte bluesky")]
