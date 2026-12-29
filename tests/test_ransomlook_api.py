"""RansomLook est lu par son API JSON : toutes les victimes d'un groupe, pas une par lien."""
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import veille


class _Reponse:
    def __init__(self, charge):
        self._charge = charge
        self.headers = {}

    def raise_for_status(self):
        return None

    def iter_content(self, chunk_size=1):
        return iter([json.dumps(self._charge).encode("utf-8")])

    def close(self):
        return None


class _Session:
    def __init__(self, par_date):
        self.par_date = par_date
        self.appels = []

    def get(self, url, params=None, **kwargs):
        self.appels.append((url, dict(params or {})))
        return _Reponse({"posts": self.par_date.get((params or {}).get("to"), [])})


def _post(groupe, victime, moment):
    return {"group_name": groupe, "post_title": victime,
            "discovered": moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}


def test_collect_ransomlook_garde_deux_victimes_du_meme_groupe():
    maintenant = datetime.now(timezone.utc)
    moment = maintenant - timedelta(minutes=30)
    jour = moment.date().isoformat()
    session = _Session({jour: [
        _post("groupe test", "Alpha SA", moment),
        _post("groupe test", "Beta SA", moment),
        _post("groupe test", "Company #242", moment),  # placeholder : hors rapport
    ]})
    articles, erreur = veille.collect_ransomlook(
        session, maintenant - timedelta(hours=1), set())

    assert erreur is None
    assert {a.title for a in articles} == {
        "Alpha SA By groupe test", "Beta SA By groupe test"}
    assert len({a.link for a in articles}) == 2
    assert {a.source for a in articles} == {veille.SOURCE_RANSOMLOOK}
    assert session.appels and all(
        url == veille.RANSOMLOOK_POSTS_URL and set(params) == {"from", "to"}
        for url, params in session.appels)

    revus, erreur = veille.collect_ransomlook(
        session, maintenant - timedelta(hours=1), {a.link for a in articles})
    assert erreur is None and revus == []


def test_collect_ransomlook_deduit_les_doublons_et_lit_chaque_jour():
    maintenant = datetime.now(timezone.utc)
    moment = maintenant - timedelta(minutes=30)
    hier = (moment - timedelta(days=1)).date().isoformat()
    aujourdhui = moment.date().isoformat()
    session = _Session({
        hier: [_post("G", "Same", moment - timedelta(days=1)),
               _post("G", "Same", moment - timedelta(days=1)),
               _post("G", "Autre", moment - timedelta(days=1))],
        aujourdhui: [_post("G", "Same", moment)],
    })
    articles, erreur = veille.collect_ransomlook(
        session, maintenant - timedelta(days=2), set())

    assert erreur is None
    assert len(articles) == 3  # doublon du jour écarté ; même victime un autre jour gardée
    assert len(session.appels) >= 2
    assert {tuple(sorted(p)) for _, p in session.appels} == {("from", "to")}


def test_collect_ransomlook_en_alerte_ne_relit_pas_les_8_semaines(monkeypatch):
    monkeypatch.setattr(veille, "ALERT_MODE", True)
    maintenant = datetime.now(timezone.utc)
    session = _Session({})
    articles, erreur = veille.collect_ransomlook(
        session, maintenant - timedelta(hours=8), set())

    assert erreur is None and articles == []
    assert 1 <= len(session.appels) <= 2
    permises = {(maintenant - timedelta(hours=8)).date().isoformat(),
                maintenant.date().isoformat()}
    assert {p["from"] for _, p in session.appels} <= permises


def test_collect_ransomlook_signale_un_format_inattendu():
    class _Format(_Session):
        def get(self, url, params=None, **kwargs):
            return _Reponse({"pas": "le bon format"})

    articles, erreur = veille.collect_ransomlook(
        _Format({}), datetime.now(timezone.utc), set())

    assert articles == []
    assert erreur == "RansomLook: format inattendu"


def test_qualite_libelle_revendication():
    assert veille.qualite_libelle_revendication("Company #242") == "générique"
    assert veille.qualite_libelle_revendication("baaajai") == "cryptique"
    assert veille.qualite_libelle_revendication("File server document dump") == "archive"
    assert veille.qualite_libelle_revendication("Apollo") == ""   # 6 lettres, pas cryptique
    assert veille.qualite_libelle_revendication("Brady") == ""


def test_analyser_volumes_ransomlook_distingue_pic_et_bruit():
    maintenant = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
    releves = []
    # pic : 5 revendications sur 3 jours ; reference 4 sur 8 semaines (0,5/semaine)
    for jour in (16, 16, 17, 17, 18):
        releves.append(("pic", f"Victime {jour}", datetime(2026, 12, jour, 10, tzinfo=timezone.utc)))
    for jour in (25, 26, 27, 28):
        releves.append(("pic", f"Ancienne {jour}", datetime(2026, 11, jour, 10, tzinfo=timezone.utc)))
    # meme volume mais reference deja forte : pas un pic
    for jour in (16, 17, 18):
        for j in range(5):
            releves.append(("normal", f"Normale {jour}-{j}", datetime(2026, 12, jour, 10, tzinfo=timezone.utc)))
    for jour in range(22, 30):
        for j in range(6):
            releves.append(("normal", f"Ancienne {jour}-{j}", datetime(2026, 11, jour, 10, tzinfo=timezone.utc)))
    # sous le seuil de 5
    for jour in (16, 17, 18):
        releves.append(("calme", f"Calme {jour}", datetime(2026, 12, jour, 10, tzinfo=timezone.utc)))

    stats = veille.analyser_volumes_ransomlook(releves, maintenant)

    assert set(stats) == {"pic"}
    assert stats["pic"]["n7"] == 5 and stats["pic"]["jours"] == 3
    assert stats["pic"]["base_sem"] == 0.5 and stats["pic"]["ratio"] == 10.0


def test_collect_ransomlook_emet_un_article_de_pic_distinct():
    maintenant = datetime.now(timezone.utc)
    fin7 = maintenant.date() - timedelta(days=1)
    jours = [fin7 - timedelta(days=i) for i in range(3)]
    par_jour = defaultdict(list)
    for jour in jours:
        for j in range(2 if jour != jours[0] else 1):
            moment = datetime(jour.year, jour.month, jour.day, 12, tzinfo=timezone.utc)
            par_jour[jour.isoformat()].append(_post("Pic", f"Victime {jour}-{j}", moment))
    # placeholder : ne doit pas devenir un article de victime
    par_jour[jours[-1].isoformat()].append(
        _post("Pic", "Company #999", datetime(jours[-1].year, jours[-1].month, jours[-1].day, 12, tzinfo=timezone.utc)))

    articles, erreur = veille.collect_ransomlook(
        _Session(par_jour), maintenant - timedelta(days=4), set())

    assert erreur is None
    pics = [a for a in articles if a.title.startswith("Ransomware claim surge: Pic")]
    assert len(pics) == 1 and pics[0].score == 9
    assert "RansomLook:" in pics[0].detail and "Unverified" in pics[0].detail
    assert all("Company #999" not in a.title for a in articles)
    assert len([a for a in articles if not a.title.startswith("Ransomware claim surge:")]) == 5
