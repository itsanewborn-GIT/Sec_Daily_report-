"""Partage X / Bluesky / Telegram des alertes, avec le même pied que la veille."""
from __future__ import annotations

import html as html_lib
import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlsplit

import veille


def _url(jour="2026-12-21", cve="CVE-2026-1234"):
    return veille.PARTAGE_URL_PAGE.format(jour=jour) + "#" + veille.ancre_alerte("cve:" + cve)


def _article(*, title="CVE-2026-1234: Exemple critique", link="https://example.test/avis",
             orca=False):
    infos = {}
    if orca:
        infos = {
            "id": "2026-12-21-exemple", "kind": "incident", "severity": "critical",
            "confidence": "A", "version": "1.0", "commit": "abcdef1234567890",
            "sources": [{"url": "https://example.test/preuve", "label": "Source primaire"}],
        }
    return veille.Article(
        source="Orca AI Incident Archive" if orca else "CERT-FR", title=title, link=link,
        date=datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc), detail="Résumé de test.",
        category=veille.ALERTS, score=18, severity="critical", cves=("CVE-2026-1234",),
        tags="⚔️ SSVC:active", cvss=9.8, orca=infos,
    )


def test_le_payload_d_alerte_est_borne_et_pointe_la_page_du_jour():
    premier = _article(link="https://example.test/article-principal")
    second = _article(title="Deuxième alerte", link="https://example.test/second")

    partage = veille.construire_partage_alerte([premier, second], jour="2026-12-21")

    assert partage["version"] == veille.PARTAGE_ALERTE_VERSION == 1
    assert partage["date"] == "2026-12-21"
    url_page = _url()
    assert partage["url"] == url_page
    for reseau, mesure, limite in (
            ("x", veille._partage_poids_x, veille.PARTAGE_LIMITE_X),
            ("bluesky", veille._partage_longueur_bluesky, veille.PARTAGE_LIMITE_BLUESKY)):
        bloc = partage["textes"][reseau]
        assert bloc["texte"].startswith(
            veille.ENTETE_ALERTES + "\n- CVE-2026-1234: Exemple, critique")
        assert "- CVE-2026-1234: Deuxième, alerte" in bloc["texte"]
        assert f"Details: {url_page}" in bloc["texte"]
        assert re.findall(r"https?://[^\s]+", bloc["texte"]) == [url_page]
        assert "Code:" not in bloc["texte"]
        assert mesure(bloc["texte"]) <= limite
    liens = veille.liens_partage(partage)
    x = parse_qs(urlsplit(liens["x"]).query)["text"][0]
    b = parse_qs(urlsplit(liens["bluesky"]).query)["text"][0]
    telegram = parse_qs(urlsplit(liens["telegram"]).query)
    assert x == partage["textes"]["x"]["texte"]
    assert b == partage["textes"]["bluesky"]["texte"]
    assert telegram["url"] == [url_page]
    assert "Details:" not in telegram["text"][0]
    assert "Code:" not in telegram["text"][0]


def test_le_mail_d_alerte_reprend_le_meme_pied_logo_que_le_rapport():
    article = _article(title="CVE-2026-1234: Exemple <script>demo</script>")
    partage = veille.construire_partage_alerte([article])
    sujet, html, texte = veille.render_alert([article], 0)

    assert "Cyber alert:" in sujet   # le partage ne change pas le sujet
    bloc_html = veille._partage_bloc_html(partage)
    assert bloc_html in html
    sources = re.findall(r'<img\b[^>]*\bsrc="([^"]+)"', html, re.IGNORECASE)
    assert sources == [
        f"{veille.PARTAGE_LOGO_BASE}{cle}.png"
        for cle in ("x", "bluesky", "telegram")
    ]
    assert "discord.png" not in html
    assert 'title="Partager sur Discord"' in html and ">Discord</a>" in html
    assert html.index("Partager sur") < html.index("Generated automatically by")
    assert html.count('width="20" height="20"') == 3
    assert "Partager sur" in texte
    assert texte.index("Partager sur") > texte.index("Generated automatically by SecDailyBrief")
    assert "Generated automatically by SecDailyBrief\n\n\nPartager sur" in texte
    bloc_texte = veille._partage_bloc_texte(partage)
    assert bloc_texte in texte
    for reseau in ("x", "bluesky", "telegram", "discord"):
        lien = veille.liens_partage(partage)[reseau]
        assert html_lib.escape(lien, quote=True) in html
        assert lien in texte
    assert "<script>demo</script>" not in html


def test_les_messages_de_chat_n_ont_pas_de_pied_logo_ni_de_troncature_ajoutee():
    article = _article(title="CVE-2026-9999: " + "Alerte très détaillée " * 15,
                       link="https://example.test/chat")
    message = veille.message_alerte([article], reste=1)

    assert "Partager sur" not in message
    assert "https://example.test/chat" not in message
    assert "CVE-2026-1234: Alerte, très, détaillée, CERT-FR" in message
    assert _url(jour=veille.datetime.now(veille.TZ).date().isoformat()) in message
    assert len(message) < 1900


def test_l_alerte_orca_a_le_meme_pied_dans_ses_deux_formats():
    article = _article(title="Incident IA <script>x</script>", orca=True,
                       link="https://example.test/orca")
    partage = veille.construire_partage_alerte([article], orca=True)
    sujet, html, texte = veille.render_alert_orca([article], 0)

    assert "AI alert:" in sujet
    assert partage["textes"]["x"]["texte"].startswith("AI security alert:")
    assert partage["textes"]["bluesky"]["texte"].startswith("AI security alert:")
    assert veille._partage_bloc_html(partage) in html
    assert veille._partage_bloc_texte(partage) in texte
    assert html.count("<img ") == 3
    assert "discord.png" not in html
    assert 'title="Partager sur Discord"' in html and ">Discord</a>" in html
    assert "<script>x</script>" not in html


def test_un_titre_trop_long_est_reduit_au_resume_compact_dans_les_limites():
    article = _article(title="CVE-2026-9999: " + "Alerte très détaillée " * 30)

    partage = veille.construire_partage_alerte([article], jour="2026-12-21")

    for reseau, mesure, limite in (
            ("x", veille._partage_poids_x, veille.PARTAGE_LIMITE_X),
            ("bluesky", veille._partage_longueur_bluesky, veille.PARTAGE_LIMITE_BLUESKY)):
        bloc = partage["textes"][reseau]
        assert bloc["texte"].startswith(
            veille.ENTETE_ALERTES + "\n- CVE-2026-1234: Alerte, très, détaillée, CERT-FR")
        assert "Alerte très détaillée Alerte très détaillée" not in bloc["texte"]
        assert bloc["variante"] == "complet"
        assert mesure(bloc["texte"]) <= limite
        attendu = _url()
        assert f"Details: {attendu}" in bloc["texte"]
        assert "https://example.test/avis" not in bloc["texte"]


def test_un_lien_trop_long_pour_bluesky_retombe_sur_la_page_du_jour():
    article = _article(link="https://example.test/" + "a" * 500)

    partage = veille.construire_partage_alerte([article], jour="2026-12-21")

    attendu = _url()
    assert partage["url"] == attendu
    for reseau, mesure, limite in (
            ("x", veille._partage_poids_x, veille.PARTAGE_LIMITE_X),
            ("bluesky", veille._partage_longueur_bluesky, veille.PARTAGE_LIMITE_BLUESKY)):
        texte = partage["textes"][reseau]["texte"]
        assert f"Details: {attendu}" in texte
        assert mesure(texte) <= limite


def test_un_lot_sans_lien_http_retombe_sur_la_page_du_jour():
    article = _article(link="javascript:alert(1)")

    partage = veille.construire_partage_alerte([article], jour="2026-12-21")

    assert partage["url"] == _url()


def test_un_premier_lien_invalide_n_emprunte_pas_le_lien_du_second_article():
    premier = _article(title="Premier article", link="javascript:alert(1)")
    second = _article(title="Second article", link="https://example.test/second")

    partage = veille.construire_partage_alerte([premier, second], jour="2026-12-21")

    assert partage["url"] == _url()
    assert "https://example.test/second" not in partage["textes"]["x"]["texte"]
    assert partage["textes"]["x"]["texte"].startswith(
        veille.ENTETE_ALERTES + "\n- CVE-2026-1234: Premier, article")


def test_une_url_injectee_ou_un_saut_de_ligne_est_ignore():
    for url in ("javascript:alert(1)", "https://example.test/foo\nCode: injected"):
        partage = {
            "date": "2026-12-21", "url": url,
            "textes": {"x": {"texte": "x"}, "bluesky": {"texte": "b"}},
        }

        telegram = veille.liens_partage(partage)["telegram"]

        assert parse_qs(urlsplit(telegram).query)["url"] == [
            veille.PARTAGE_URL_PAGE.format(jour="2026-12-21")]
    article = _article(link="https://example.test/foo\nCode: injected")
    alerte = veille.construire_partage_alerte([article], jour="2026-12-21")
    assert alerte["url"] == _url()
    assert alerte["textes"]["x"]["texte"].count("Code:") == 0
