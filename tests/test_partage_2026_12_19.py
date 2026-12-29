"""Partage du rapport : les textes X/Bluesky du 19 décembre et les liens d'intention.

Les articles reprennent les cinq « TOP PRIORITIES » du rapport du 19 décembre 2026
(titres, produits, CVSS, EPSS, couverture, badges SSVC tels que le rapport les a écrits).
Le texte X attendu est l'exemple validé par l'utilisateur, traduit en anglais.
"""
from datetime import datetime, timezone
from urllib.parse import parse_qs, quote, urlsplit

import veille

EXEMPLE_X = "\n".join([
    "🚨 New #Cybersecurity alerts",
    "- Barracuda ESG: actively exploited, logs erasable (CVSS 9.8)",
    "- Mitel MiCollab/MiVoice: actively exploited (CVSS 9.9)",
    "- Langflow: automatable RCE",
    "Details: https://itsanewborn-git.github.io/SecDailyBrief/social/2026-12-19.html",
])

BLUESKY = "\n".join([
    "🚨 New #Cybersecurity alerts",
    "- Barracuda ESG: actively exploited, logs erasable (CVSS 9.8)",
    "- Mitel MiCollab/MiVoice: actively exploited (CVSS 9.9)",
    "- Langflow: automatable RCE",
    "Details: https://itsanewborn-git.github.io/SecDailyBrief/social/2026-12-19.html",
])


def _a(titre, source, lien, tags, cves, cvss, epss, product, corroborated, ttps, score):
    return veille.Article(
        source=source, title=titre, link=lien,
        date=datetime(2026, 12, 19, 6, 0, tzinfo=timezone.utc),
        category=veille.ALERTS, tags=tags, cves=cves, cvss=cvss, epss=epss,
        product=product, corroborated=corroborated, ttps=ttps, score=score, severity="🔴",
    )


def _articles_du_19():
    return [
        _a("Barracuda email gateways are under attack again; this time, attackers can erase the logs",
           "CSO Online",
           "https://www.csoonline.com/article/4263329/barracuda-email-gateways-are-under-attack-again-this-time-attackers-can-erase-the-logs.html",
           "⚔️ SSVC:active 💥", ("CVE-2026-111560",), 9.8, 0.77,
           "barracuda email security gateway 300 firmware", 5, ("T1566",), 27),
        _a("FLOWWEAVER Langflow CVE-2026-9198 RCE Exploit", "Sploitus",
           "https://sploitus.com/exploit?id=9D837835-DA1A-51B6-8E08-1565E981E588&utm_source=rss&utm_medium=rss",
           "⚔️ SSVC:active 🤖 SSVC:automatable 🎯 💥", ("CVE-2026-9198",), None, 0.71,
           None, 0, ("T1190",), 24),
        _a("CVE-2026-146888: Mitel MiCollab", "CISA KEV",
           "https://nvd.nist.gov/vuln/detail/CVE-2026-146888",
           "⚔️ SSVC:active 💥", ("CVE-2026-146888",), 9.0, None, None, 3, (), 23),
        _a("CVE-2026-146868: Mitel MiCollab and MiVoice", "CISA KEV",
           "https://nvd.nist.gov/vuln/detail/CVE-2026-146868",
           "⚔️ SSVC:active 💥", ("CVE-2026-146868",), 9.9, None, None, 3, (), 22),
        _a("CVE-2018-15957: Adobe ColdFusion", "CISA KEV",
           "https://nvd.nist.gov/vuln/detail/CVE-2018-15957",
           "🤖 SSVC:automatable 🎯 💥", ("CVE-2018-15957",), 9.8, 0.27891,
           "adobe coldfusion", 0, (), 21),
    ]


def _groupe_complet():
    """Les cinq priorités plus le remplissage nécessaire aux compteurs du 19/12 (412, 92, 151, 205)."""
    base = _articles_du_19()
    extras = []
    for i in range(87):
        extras.append(veille.Article(
            source="X", title=f"Filler critical {i}", link=f"https://example.org/c{i}",
            date=datetime(2026, 12, 19, tzinfo=timezone.utc), score=0, severity="🔴"))
    for i in range(151):
        extras.append(veille.Article(
            source="X", title=f"Filler important {i}", link=f"https://example.org/i{i}",
            date=datetime(2026, 12, 19, tzinfo=timezone.utc), score=0, severity="🟠"))
    for i in range(169):
        extras.append(veille.Article(
            source="X", title=f"Filler neutre {i}", link=f"https://example.org/n{i}",
            date=datetime(2026, 12, 19, tzinfo=timezone.utc), score=0))
    for k in range(200):
        art = extras[k]
        art.cves = (f"CVE-2024-{10000 + k}",)
    return {"X": base + extras}


def _partage(monkeypatch=None):
    ancien = list(veille.KEV_VULNS)
    veille.KEV_VULNS[:] = [{"cveID": c} for c in (
        "CVE-2026-146868", "CVE-2026-146888", "CVE-2026-9198", "CVE-2026-151754",
        "CVE-2026-111560",
    )]
    try:
        return veille.construire_partage(_groupe_complet(), max_articles=1000, jour="2026-12-19")
    finally:
        veille.KEV_VULNS[:] = ancien


def test_le_texte_x_du_19_decembre_est_le_texte_valide_en_anglais():
    partage = _partage()
    x = partage["textes"]["x"]
    assert x["texte"] == EXEMPLE_X
    assert x["poids"] == 207 and x["limite"] == 280
    assert x["nb_elements"] == 3 and x["avec_cvss"] is True and x["variante"] == "complet"


def test_le_texte_bluesky_du_19_decembre_tient_en_300_caracteres():
    partage = _partage()
    b = partage["textes"]["bluesky"]
    assert b["texte"] == BLUESKY
    assert b["poids"] == 253 and b["limite"] == 300
    assert b["poids"] <= b["limite"]
    assert b["nb_elements"] == 3 and b["avec_cvss"] is True
    assert b["variante"] == "complet"


def test_les_trois_retenus_sont_dans_l_ordre_du_post():
    partage = _partage()
    assert [c["nom"] for c in partage["retenus"]] == [
        "Barracuda ESG", "Mitel MiCollab/MiVoice", "Langflow",
    ]
    assert partage["compteurs"] == {"total": 412, "critiques": 92, "importants": 151, "cves": 205}
    assert len(partage["priorites"]) == 5
    assert partage["date"] == "2026-12-19"
    assert partage["version"] == veille.PARTAGE_VERSION


def test_le_regroupement_mitel_reunit_cve_et_garde_le_cvss_le_plus_haut():
    partage = _partage()
    mitel = next(c for c in partage["retenus"] if c["nom"].startswith("Mitel"))
    assert mitel["cvss"] == 9.9
    assert mitel["cves"] == ["CVE-2026-146868", "CVE-2026-146888"]
    assert mitel["exploitation_active"] is True
    assert mitel["kev"] is True


def test_le_partage_est_serialisable_en_json():
    import json

    partage = _partage()
    relu = json.loads(json.dumps(partage, ensure_ascii=False))
    assert relu["textes"]["x"]["texte"] == EXEMPLE_X
    assert relu["date"] == "2026-12-19"


def test_liens_d_intention_x_et_bluesky():
    partage = _partage()
    liens = veille.liens_partage(partage)
    x = urlsplit(liens["x"])
    assert x.netloc == "x.com" and x.path == "/intent/tweet"
    assert parse_qs(x.query)["text"] == [EXEMPLE_X]

    b = urlsplit(liens["bluesky"])
    assert b.netloc == "bsky.app" and b.path == "/intent/compose"
    assert parse_qs(b.query)["text"] == [BLUESKY]


def test_lien_telegram_porte_la_page_et_le_texte_sans_doubler_le_lien():
    partage = _partage()
    liens = veille.liens_partage(partage)
    t = urlsplit(liens["telegram"])
    assert t.netloc == "t.me" and t.path == "/share/url"
    params = parse_qs(t.query)
    assert params["url"] == [
        "https://itsanewborn-git.github.io/SecDailyBrief/social/2026-12-19.html"
    ]
    texte = params["text"][0]
    assert texte == "\n".join(
        ligne for ligne in EXEMPLE_X.splitlines() if not ligne.startswith("Details: ")
    )
    assert "https://itsanewborn-git.github.io" not in texte


def test_le_logo_discord_ouvre_le_client_web_sans_pretendre_a_un_intent():
    partage = _partage()
    assert veille.liens_partage(partage)["discord"] == "https://discord.com/app"


def test_le_mail_html_porte_partager_sur_avec_trois_logos_et_discord_en_texte():
    partage = _partage()
    html = veille.render_html(_groupe_complet(), [], max_articles=1000, partage=partage)
    assert "Partager sur" in html
    noms = {"x": "X", "bluesky": "Bluesky", "telegram": "Telegram"}
    for cle in ("x", "bluesky", "telegram"):
        assert f'src="{veille.PARTAGE_LOGO_BASE}{cle}.png"' in html
        assert f'alt="{noms[cle]}"' in html
        assert f'title="Partager sur {noms[cle]}"' in html
    assert html.count("<img ") == 3
    assert html.count('width="20" height="20"') == 3
    assert "discord.png" not in html
    assert 'title="Partager sur Discord"' in html and ">Discord</a>" in html
    assert 'style="text-decoration:none;color:#555;font-weight:600;margin:0 2px">Discord</a>' in html
    assert html.index("Partager sur") < html.index("Generated automatically by SecDailyBrief")
    liens = veille.liens_partage(partage)
    # le lien d'intention X est bien dans le HTML, échappé comme attribut
    assert veille.html.escape(liens["x"], quote=True) in html
    assert 'href="https://x.com/intent/tweet?text=' in html
    assert f'href="{veille.PARTAGE_URL_DISCORD}"' in html
    assert "target=\"_blank\"" in html and "noopener noreferrer" in html


def test_le_texte_du_rapport_porte_les_quatre_liens_en_clair():
    partage = _partage()
    texte = veille.render_text(_groupe_complet(), [], max_articles=1000, partage=partage)
    liens = veille.liens_partage(partage)
    assert "Partager sur" in texte
    for reseau in ("x", "bluesky", "telegram", "discord"):
        assert liens[reseau] in texte
    # le PDF est construit sur ce texte : chaque URL http(s) y devient un lien ReportLab
    assert texte.index("Partager sur") > texte.index("Generated automatically by SecDailyBrief")


def test_les_textes_du_mail_et_du_partage_ne_sont_calcules_qu_une_fois():
    """Le rendu par défaut et le partage explicite donnent le même pied."""
    # Le rendu par défaut prend la date du jour : on construit le partage du jour pour
    # comparer ce qui est comparable (aucune dépendance à la date du test).
    aujourdhui = veille.construire_partage(_groupe_complet(), max_articles=1000)
    html = veille.render_html(_groupe_complet(), [], max_articles=1000, partage=aujourdhui)
    autre = veille.render_html(_groupe_complet(), [], max_articles=1000)
    assert html == autre
    texte = veille.render_text(_groupe_complet(), [], max_articles=1000, partage=aujourdhui)
    assert texte == veille.render_text(_groupe_complet(), [], max_articles=1000)


def test_sans_priorite_le_partage_reste_valide():
    partage = veille.construire_partage({"X": []}, max_articles=1000, jour="2026-12-19")
    assert partage["priorites"] == [] and partage["retenus"] == []
    x = partage["textes"]["x"]["texte"]
    assert x.startswith("🚨 New #Cybersecurity alerts")
    assert x.endswith(
        "Details: https://itsanewborn-git.github.io/SecDailyBrief/social/2026-12-19.html")
    assert partage["textes"]["x"]["nb_elements"] == 0
    assert "Partager sur" in veille.render_html({"X": []}, [], max_articles=1000)


def test_le_nom_court_d_un_produit_et_les_details_du_titre():
    assert veille._partage_nom_court(
        "CVE-2026-146868: Mitel MiCollab and MiVoice", None
    ) == "Mitel MiCollab/MiVoice"
    assert veille._partage_nom_court(
        "barracuda email gateways ...", "barracuda email security gateway 300 firmware"
    ) == "Barracuda ESG"
    c = {"titre": "... attackers can erase the logs", "nom": "Barracuda ESG",
         "exploitation_active": True, "cvss": 9.8}
    assert veille._partage_qualifier(c) == "actively exploited, logs erasable (CVSS 9.8)"
    assert veille._partage_poids_x("https://example.org/" + "a" * 100) == 23
    assert veille._partage_poids_x("github.com/itsanewborn-GIT/SecDailyBrief") == 23
    assert veille._partage_poids_x("abc") == 3
    assert veille._partage_poids_x("中") == 2
    assert veille._partage_longueur_bluesky("éàçù") == 4


def test_le_partage_quotidien_raccourcit_le_lien_des_textes_et_des_intentions(monkeypatch):
    vus = []

    def court(url):
        vus.append(url)
        return "https://is.gd/daily"

    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", court)
    partage = veille.construire_partage(
        _groupe_complet(), max_articles=1000, jour="2026-12-19")
    long = veille.PARTAGE_URL_PAGE.format(jour="2026-12-19")

    assert vus == [long]
    assert partage["url"] == "https://is.gd/daily"
    for reseau in ("x", "bluesky"):
        texte = partage["textes"][reseau]["texte"]
        assert "Details: https://is.gd/daily" in texte and long not in texte
    liens = veille.liens_partage(partage)
    assert parse_qs(urlsplit(liens["x"]).query)["text"] == [
        partage["textes"]["x"]["texte"]]
    assert parse_qs(urlsplit(liens["bluesky"]).query)["text"] == [
        partage["textes"]["bluesky"]["texte"]]
    telegram = parse_qs(urlsplit(liens["telegram"]).query)
    assert telegram["url"] == ["https://is.gd/daily"]
    assert "Details:" not in telegram["text"][0]


def test_le_mail_quotidien_utilise_le_lien_court_dans_le_html_et_le_texte(monkeypatch):
    vus = []

    def court(url):
        vus.append(url)
        return "https://is.gd/daily"

    monkeypatch.setattr(veille, "RACCOURCIR_ALERTES", court)
    html = veille.render_html(_groupe_complet(), [], max_articles=1000)
    texte = veille.render_text(_groupe_complet(), [], max_articles=1000)

    long = veille.PARTAGE_URL_PAGE.format(
        jour=veille.datetime.now(veille.TZ).date().isoformat())
    assert vus == [long] * 2
    for rendu in (html, texte):
        assert "is.gd%2Fdaily" in rendu
        assert long not in rendu and quote(long, safe="") not in rendu
