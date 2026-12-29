"""CERT Santé reste catalogué mais est temporairement écarté de la collecte et des alertes."""
import veille


def test_cert_sante_desactive_et_reversible():
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "CERT Santé (FR)")
    assert source["disabled"] is True
    assert source["url"] == "https://esante.gouv.fr/rss-alertes-vulnerabilites.xml"
    assert "CERT Santé (FR)" not in {s["name"] for s in veille.ALERT_SOURCES}
    assert "CERT Santé (FR)" not in {s["name"] for s in veille.sources_alerte()}
    # Les autres collecteurs épinglés et l'Orca ne changent pas.
    assert len([s for s in veille.RSS_SOURCES if not s.get("disabled")]) == 187


def test_zataz_est_reactive_apres_la_fin_du_challenge_cloudflare():
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "Zataz")
    assert not source.get("disabled")
    assert source["url"] == "https://www.zataz.com/feed/"
    assert source["category"] == veille.BLOGS
    assert "Zataz" in {s["name"] for s in veille.RSS_SOURCES if not s.get("disabled")}


def test_frenchbreaches_garde_son_flux_principal_avec_un_secours_officiel():
    source = next(s for s in veille.RSS_SOURCES if s["name"] == "FrenchBreaches")
    assert not source.get("disabled")
    assert source["url"] == "https://frenchbreaches.com/feed.xml"
    assert source["url_secours"] == "https://frenchbreaches.com/blog/feed.xml"
