#!/usr/bin/env python3
"""NourSECBot: daily cyber-security & OSINT watch delivered by e-mail.

Corrected version: per-source isolation, tolerant environment variables,
atomic state writes, KEV cache, EPSS from CSV and a hard e-mail size cap.
"""
from __future__ import annotations

import contextlib
import csv
import hashlib
import hmac
import html
import io
import ipaddress
import json
import logging
import logging.handlers
import os
import random
import re
import shutil
import smtplib
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import unicodedata
import zipfile
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.charset import Charset
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email import policy as email_policy
from email.utils import formatdate, make_msgid
from pathlib import Path
from urllib.parse import quote, quote_plus, urlencode, urljoin, urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo

import feedparser
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
#: Journal fichier : le publieur social relit les lignes « major … » pour rediger les posts
#: d'alerte (il attend un horodatage en tete, format « %Y-%m-%d %H:%M:%S »). Sans ce fichier,
#: les lots d'alerte partent avec un simple numero de CVE et aucun mot-cle. Mesure du
#: 2 janvier 2027 : le publieur lisait journal.log, que rien n'ecrivait, et composait
#: « - CVE-2026-156503: » vide. Le fichier est sauvegarde avec l'etat (branche data).
JOURNAL_FICHIER = "journal.log"
JOURNAL_MAX_OCTETS = 2_000_000
try:
    _journal = logging.handlers.RotatingFileHandler(
        JOURNAL_FICHIER, maxBytes=JOURNAL_MAX_OCTETS, backupCount=1, encoding="utf-8")
    _journal.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S"))
    _journal.setLevel(logging.INFO)
    logging.getLogger().addHandler(_journal)
except OSError:  # disque en lecture seule : le rapport continue, seul le journal manque
    pass
log = logging.getLogger("noursecbot")


def _env_int(name: str, default: int, minimum: int = 1, *legacy: str) -> int:
    """Read an integer from the environment without ever failing the run."""
    for key in (name, *legacy):
        raw = os.environ.get(key, "").strip()
        if not raw:
            continue
        try:
            value = int(raw)
        except ValueError:
            log.warning("%s=%r is not an integer; default: %d", key, raw, default)
            return default
        if value < minimum:
            log.warning("%s=%d < minimum %d; default: %d", key, value, minimum, default)
            return default
        return value
    return default


def _env_bool(name: str, default: bool, *legacy: str) -> bool:
    """Read a loose boolean ("1", "yes", "oui", "on"...) from the environment."""
    for key in (name, *legacy):
        raw = os.environ.get(key, "").strip().lower()
        if raw:
            return raw in {"1", "true", "yes", "oui", "on"}
    return default


def _env_str(name: str, default: str, *legacy: str) -> str:
    """Read a string from the environment, keeping the previous names working."""
    for key in (name, *legacy):
        raw = os.environ.get(key, "").strip()
        if raw:
            return raw
    return default


#: Secrets remis par le lanceur apres le chargement du module, et effaces de l'environnement.
#: Le tube les pose dans `os.environ` pour que les constantes lues a l'import les voient ; le
#: lanceur les recopie ici puis les retire, afin qu'un vidage de `/proc/<pid>/environ` pendant
#: les minutes du run ne montre plus le mot de passe SMTP ni l'URL d'un webhook (S-05).
SECRETS_RECUS: dict[str, str] = {}


def _secret(cle: str) -> str:
    """Valeur secrete : ce que le lanceur a remis, sinon l'environnement (execution en CI).

    Sans `strip` : un mot de passe est rendu tel quel, espaces compris.
    """
    return SECRETS_RECUS.get(cle) or os.environ.get(cle) or ""


# --- Configuration -----------------------------------------------------------
SEEN_FILE = "seen.json"          # liens déjà envoyés (commité dans le dépôt par le workflow)
SEEN_MAX = 3000
DB_FILE = "stats.db"             # statistiques historiques SQLite (commité aussi)
DB_RETENTION_DAYS = 400
KEV_CACHE_FILE = "kev_cache.json"  # dernier catalogue KEV réussi (secours hors ligne)
SSVC_CACHE_FILE = "ssvc_cache.json"  # décisions SSVC du CISA déjà lues (une par CVE)
SSVC_MAX_CVE = 40                    # bornée : ~5 Ko par CVE, soit 0,2 Mo par run
SSVC_CACHE_TTL_DAYS = 7              # un 404 ou une décision sont revérifiés après une semaine
SSVC_CACHE_VERSION = 2
# Liste cumulative des CVE dotées d'un module Metasploit : seule la différence importe.
METASPLOIT_URL = "https://feeds.ecrimelabs.net/data/metasploit-cve"
METASPLOIT_CACHE_FILE = "metasploit_cache.json"
METASPLOIT_MAX = _env_int("METASPLOIT_MAX", 10, 1)
# Télémétrie des pots de miel OffSeq : nombre de tentatives observées par CVE sur sept jours.
MIRAGE_URL = "https://feeds.offseq.com/mirage-feed/latest/cves-7d.csv"
#: Sightings d'exploitation de Vulnerability-Lookup (CIRCL), lecture publique.
CIRCL_URL = "https://vulnerability.circl.lu/api/sighting/"
CVE_LIST_V5_ENABLED = _env_bool("CVE_LIST_V5_ENABLED", False)
CVE_LIST_V5_API = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest"
CVE_LIST_V5_CACHE_FILE = "cvelistv5_cache.json"
CVE_LIST_V5_MAX_ZIP = 8_000_000
CVE_LIST_V5_MAX_JSON = 16_000_000
CVE_LIST_V5_MAX_FICHES = 5_000

MAX_EMAIL_ARTICLES = _env_int("MAX_EMAIL_ARTICLES", 1000, 20, "MAX_ARTICLES_EMAIL")
# Plafond par défaut du rapport rendu (HTML + texte, avant encodage). Le plus gros rapport mesuré
# le 17 décembre 2026 faisait 468 700 octets bruts (641 986 octets une fois encodé en courriel) :
# 8 Mo laissent plus de dix-sept fois la marge observée. 0 désactive explicitement le plafond.
MAX_EMAIL_BYTES = _env_int("MAX_EMAIL_BYTES", 8_000_000, 0)
# base64 = universel (tout serveur SMTP) ; 8bit = ~26 % plus léger mais suppose 8BITMIME (Gmail OK).
EMAIL_ENCODING = _env_str("EMAIL_ENCODING", "base64").lower()

WINDOW_HOURS = _env_int("WINDOW_HOURS", 27, 1, "FENETRE_HEURES")  # 27 h : un jour plus la marge de dérive des créneaux
KEV_DAYS = _env_int("KEV_DAYS", 2, 1, "CISA_JOURS")  # 2 : KEV ajoutées sur les 2 derniers jours
MAX_PER_SOURCE = 30

# GitHub abandonne parfois des déclenchements planifiés (documenté « best-effort ») : le workflow
# quotidien est donc planifié plusieurs fois dans la matinée, et cette clé retient la date du
# dernier rapport réellement envoyé, pour ne jamais envoyer deux fois le même jour.
META_DERNIERE_VEILLE = "derniere_veille"
#: Marqueur de secours de la meme information, ecrit a cote de la base : une base verrouillee,
#: pleine ou corrompue faisait echouer la garde anti-doublon *ouverte*, et deux creneaux le
#: meme jour envoyaient deux fois le rapport.
MARQUEUR_DERNIERE_VEILLE = "derniere_veille.json"
FORCE_VEILLE = _env_bool("FORCE_VEILLE", False)
MAX_KEV = 25
#: GitHub : lecture paginee par jour, plafond de collecte puis de conservation.
MAX_GITHUB_COLLECT = _env_int("MAX_GITHUB_COLLECT", 1000, 100)
GITHUB_PAGES_PER_DAY = _env_int("GITHUB_PAGES_PER_DAY", 10, 1)
MAX_GITHUB_ADVISORIES = _env_int("MAX_GITHUB_ADVISORIES", 200, 25)
TIMEOUT = 15
#: Un `Retry-After` plus long est plafonné, avec une petite gigue pour ne pas repartir
#: tous les fils à la même seconde. Le plafond reste court pour un run d'alerte.
RETRY_AFTER_MAX = _env_int("RETRY_AFTER_MAX", 10, 1)
RETRY_GIGUE_MAX = 0.5
#: Duree totale d'une reponse, en secondes : `TIMEOUT` ne borne que chaque lecture de socket,
#: donc un serveur qui distille son corps un octet a la fois ne le depasse jamais. Sans cette
#: echeance, un flux lent immobilise un fil du pool et le run ne se termine pas.
DELAI_TOTAL_REPONSE = _env_int("DELAI_TOTAL_REPONSE", 90, 5)
#: Plafond d'une réponse HTTP : un flux hostile, ou un export qui grossit, ne doit pas faire
#: monter le processus à plusieurs Go sans que la source fautive soit nommée.
TAILLE_MAX_REPONSE = _env_int("TAILLE_MAX_REPONSE", 8_000_000, 100_000)
#: Plafond de décompression du CSV quotidien d'EPSS. Il décompresse à environ 12,7 Mo (mesure
#: du 3 décembre 2026 : 2,9 Mo compressés, 12 696 351 octets), donc le plafond général de
#: 8 Mo rejetait le fichier légitime et renvoyait chaque run sur l'API. Le plafond reste
#: borné : c'est une limite de sécurité, pas une absence de limite.
TAILLE_MAX_EPSS = _env_int("TAILLE_MAX_EPSS", 32_000_000, 1_000_000)
#: Budget des enrichissements, en secondes à partir du début du run. Les boucles d'enrichissement
#: (CVSS, SSVC) s'arrêtent proprement au-delà, au lieu de laisser le planificateur tuer le
#: processus au milieu d'un envoi (M-4 : 40 CVE x 15 s valaient 600 s à elles seules).
BUDGET_ENRICHISSEMENT = _env_int("BUDGET_ENRICHISSEMENT", 600, 30)
_ECHEANCE: float | None = None


class BudgetCollecteEpulse(requests.RequestException):
    """Le budget du run est epuise : aucun nouvel essai HTTP ne doit partir."""


def demarrer_budget(secondes: int | None = None) -> None:
    """Fixe l'échéance des enrichissements pour ce run (None : le budget par défaut)."""
    global _ECHEANCE
    _ECHEANCE = time.monotonic() + (BUDGET_ENRICHISSEMENT if secondes is None else secondes)


def _budget_epuise() -> bool:
    """Vrai quand l'échéance du run est passée ; les boucles d'enrichissement s'arrêtent."""
    return _ECHEANCE is not None and time.monotonic() >= _ECHEANCE

TIMEZONE_NAME = _env_str("TZ", "Europe/Brussels")
try:
    TZ = ZoneInfo(TIMEZONE_NAME)
except Exception:  # noqa: BLE001 - tzdata absent sur certaines installations Windows
    log.warning("Time zone %r unavailable: falling back to UTC", TIMEZONE_NAME)
    TZ = timezone.utc

# Priorités du jour
TOP_N = 5
TOP_MAX_KEV = 3                  # au plus 3 places sur 5 pour les entrées CISA KEV
KEV_ALWAYS_CRITICAL = _env_bool("KEV_ALWAYS_CRITICAL", False, "KEV_TOUJOURS_CRITIQUE")

# Rapport glissant : par défaut, on ne filtre plus les liens déjà envoyés.
# Chaque exécution couvre les WINDOW_HOURS dernières heures, même si les
# articles étaient déjà dans le mail de la veille.
IGNORE_SEEN = _env_bool("IGNORE_SEEN", True, "IGNORER_DEJA_VUS")

# Section « Toujours d'actualité » et classement des fournisseurs
REMINDERS_N = 5
REMINDERS_DAYS = 14              # CVE vues pour la 1re fois il y a 3 à 14 jours...
REMINDERS_MIN_DAYS = 3           # ... pas moins : « vue il y a 2 jours » n'est pas un rappel
REMINDERS_EPSS_MIN = 0.5         # ... avec EPSS >= 50 %, ou utilisées par des ransomwares
VENDORS_N = _env_int("VENDORS_N", 5, 0)   # 0 = masquer complètement le classement des fournisseurs
VENDORS_DAYS = 30

# Rubriques par pays : nombre d'articles listés par pays, et plafond global.
MAX_ARTICLES_PER_COUNTRY = 6
MAX_COUNTRY_ARTICLES = 45
MAX_COUNTRY_FLAGS = 4            # au-delà, les drapeaux saturent la ligne de titre
MAX_STACK_PER_PRODUCT = 6        # rubrique « ta stack » : articles listés par produit
MAX_STACK_ARTICLES = 24          # ... et au total
SHOW_COUNTRY_LINKS = _env_bool("SHOW_COUNTRY_LINKS", True, "AFFICHER_LIENS_PAYS")

# Aperçu : la même collecte et la même mise en page, mais rien n'est envoyé ni mémorisé.
# Le chemin est résolu ici car l'aperçu s'exécute dans un dossier temporaire (voir
# _preview_state), où les chemins relatifs d'état pointent vers une copie jetable.
PREVIEW = "--preview" in sys.argv[1:] or _env_bool("PREVIEW", False)
PREVIEW_OUT = os.path.abspath(_env_str("PREVIEW_OUT", "preview"))
# Archive du rapport réellement envoyé : `archive/AAAA-MM-JJ.html`, `.txt` et
# `.partage.json`. Elle sert la page sociale du jour, qui lit ces trois fichiers
# (contrat de lecture du dépôt SecDailyBrief-social). Écrite après l'envoi, purgée
# au-delà de `ARCHIVE_JOURS`, et jamais un motif d'échec du passage.
ARCHIVE_DIR = os.path.abspath(_env_str("ARCHIVE_DIR", "archive"))
ARCHIVE_JOURS = _env_int("ARCHIVE_JOURS", 30, minimum=1)
# Un rapport dégradé n'est pas un rapport : par défaut il ne part pas, et la journée reste
# ouverte pour le passage suivant. SEND_IF_DEGRADED=1 rétablit l'ancien comportement.
SEND_IF_DEGRADED = _env_bool("SEND_IF_DEGRADED", False)

# Rempli par collect_cisa_kev : le catalogue KEV complet sert au classement des fournisseurs
# et à la synchronisation de la base.
KEV_VULNS: list[dict] = []

# Résultat de chaque source au run courant : (succès, erreur, nombre d'articles). Rempli par
# collect_source() dans les fils, puis écrit en base une fois la collecte terminée.
SOURCE_RESULTS: dict[str, tuple[bool, str | None, int]] = {}


@dataclass
class SourceOutcome:
    """Compte rendu stable d'une source pour ce run, succès, panne ou non-tentative."""
    nom: str
    etat: str
    tentatives: int = 0
    articles: int = 0
    octets: int = 0
    duree_ms: int = 0
    cache_age_s: int | None = None
    cause: str | None = None
    next_attempt_at: str | None = None


#: Toutes les sources du catalogue pour ce run, y compris désactivées et non configurées.
SOURCE_OUTCOMES: dict[str, SourceOutcome] = {}

#: Événement final de run (contrat versionné) et sortie structurée des livraisons.
RUN_EVENT_FILE = _env_str("RUN_EVENT_FILE", "")
RUN_EVENT_SCHEMA = "secdailybrief.run"
RUN_EVENT_VERSION = 1
_EVENEMENT_RUN: dict = {}
_DEBUT_RUN = 0.0
ETAT_DB: dict = {"open": False, "schema_version": None}
DELIVERY_RESULTS: list[dict] = []

#: Sources réellement tentées pendant ce run. Les flux désactivés et les collecteurs sans clé
#: n'en font pas partie : ce sont les sources qui comptent pour le bandeau et ses seuils.
SOURCES_TENTEES: set[str] = set()

#: Cache de secours utilisé pendant ce run, avec son âge en secondes (None : date inconnue).
CACHE_FALLBACKS: dict[str, int | None] = {}

#: Date du plus recent article *publie* par chaque flux, meme quand ses articles ne sont pas
#: retenus. C'est ce que mesure le bandeau des sources silencieuses : la sante du flux, pas
#: notre propre filtrage.
SOURCE_FRAICHEUR: dict[str, str] = {}

#: Titres écartés faute d'écriture lisible, par source. Comptés, jamais tus.
LANGUES_ECARTEES: dict[str, int] = {}


def _noter_fraicheur(nom: str, entrees) -> None:
    """Retient la date du plus recent article du flux, sans le moindre filtrage."""
    recentes = []
    for entree in entrees:
        for cle in ("published_parsed", "updated_parsed"):
            valeur = entree.get(cle)
            if valeur:
                try:
                    recentes.append(datetime(*valeur[:6], tzinfo=timezone.utc))
                except (TypeError, ValueError):
                    pass  # entree de flux illisible : on ignore, le reste du flux reste valide
                break
    if recentes:
        SOURCE_FRAICHEUR[nom] = max(recentes).date().isoformat()
# Sources qui répondent depuis une autre adresse que celle configurée : nom -> URL finale.
SOURCE_MOVED: dict[str, str] = {}

# Enrichissement (tout est optionnel : sans clé ou en cas d'erreur, le rapport part quand même)
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# La liste des sources, tenue à jour dans le dépôt : le rapport y renvoie au lieu de la recopier.
SOURCES_URL = "https://github.com/itsanewborn-GIT/Sec_Daily_report-/blob/main/SOURCES.md"
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
MAX_CVSS = _env_int("MAX_CVSS", 30 if NVD_API_KEY else 10, 1)  # NVD : 5 req/30 s sans clé

# SMTP : Gmail par défaut, mais configurable pour un autre fournisseur.
SMTP_HOST = _env_str("SMTP_HOST", "smtp.gmail.com") or "smtp.gmail.com"
SMTP_SECURITY = _env_str("SMTP_SECURITY", "ssl", "SMTP_SECURITE").lower()
SMTP_PORT = _env_int("SMTP_PORT", 587 if SMTP_SECURITY == "starttls" else 465, 1)

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)

# Types annoncés lors de la lecture d'un flux. Un lecteur RSS les envoie toujours ; certains
# pare-feux refusent un client qui ne déclare rien. Volontairement limité aux appels de flux
# pour ne pas influencer les réponses JSON (NVD, KEV, GitHub).
_FEED_ACCEPT = ("application/rss+xml, application/atom+xml, application/xml;q=0.9, "
                "text/xml;q=0.8, */*;q=0.7")

# Agent de repli, honnête sur l'identité du client. Plusieurs sites refusent un client qui se
# déclare navigateur sans en être un (Schneier, NVISO, Hackmageddon répondent 403 ou coupent la
# connexion) alors qu'ils acceptent un agent de lecteur de flux.
FEED_READER_UA = "SecDailyBrief/1.0 (+https://github.com/itsanewborn-GIT/Sec_Daily_report-)"

#: Hôtes qui refusent un client qui ne **déclare** pas son trafic dans son `User-Agent`.
#: Mesuré le 1er janvier 2027 sur `www.sec.gov/cgi-bin/browse-edgar` : `python-requests` → 403,
#: `Python-urllib` → 403, une chaîne `Mozilla/5.0 … Chrome/122` → 403 (« Your Request
#: Originates from an Undeclared Automated Tool »), et l'ajout de l'URL du projet — la forme que
#: recommande la RFC 9110 — ramène le 403 : `SecDailyBrief/1.0 (+https://github.com/…)` est
#: refusé là où `SecDailyBrief/1.0 (contact@exemple.be)` répond 200. Nom du logiciel et adresse
#: électronique, donc, et rien d'autre. L'hôte et ses sous-domaines (`efts.sec.gov`) suivent la
#: même règle. Contourner ce filtre (rotation d'IP, agent de navigateur aléatoire) est exclu par
#: `SECURITY.md` : se déclarer est la correction, se masquer serait l'incident.
HOTES_AGENT_DECLARE = ("sec.gov",)

#: Version annoncée par l'agent déclaré. Le contact ne vit pas ici : il vient de la
#: configuration de l'utilisateur, jamais d'un fichier suivi (règle n° 7 de la release).
AGENT_DECLARE_VERSION = "1.0"

#: Un contact recevable : une adresse électronique seule, sans espace, sans parenthèse et sans
#: URL. Un agent qui porte autre chose est refusé par la SEC, donc ne pas le construire.
_RE_CONTACT_AGENT = re.compile(
    r"[^()<>@\s,;:/\\]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z]{2,}")

#: Un 429 ou une panne serveur ne se corrige pas en changeant d'agent : réessayer sous un autre
#: nom multiplie les requêtes et aggrave le dépassement de quota. Ces codes remontent tels quels.
_PAS_DE_REPLI = frozenset({429, 500, 502, 503, 504})

# Empreinte IBM en Europe : chaque pays où IBM possède une entité ou un bureau.
# Chaque entrée porte les mots-clés qui marquent un article, les liens de l'autorité
# nationale (le CCB pour la Belgique) et un site de sécurité local fiable.
COUNTRIES: dict[str, dict] = {
    "EU": {
        "name": "European Union",
        "flag": "🇪🇺",
        "keywords": [
            "european union", "union européenne", "european commission",
            "commission européenne", "european parliament", "parlement européen",
            "cert-eu", "enisa", "europol", "eurojust", "nato", "eu agency",
            "nis2", "gdpr", "rgpd", "dora", "cyber resilience act", "european",
        ],
        "links": [
            ("CERT-EU", "https://cert.europa.eu/"),
            ("ENISA", "https://www.enisa.europa.eu/"),
            ("NIS2", "https://digital-strategy.ec.europa.eu/en/policies/nis2-directive"),
        ],
    },
    "AT": {
        "name": "Austria",
        "flag": "🇦🇹",
        "keywords": [
            "austria", "autriche", "österreich", "osterreich", "austrian",
            "autrichien", "vienna", "wien",
        ],
        "links": [
            ("CERT.at", "https://www.cert.at/"),
            ("Onlinesicherheit", "https://www.onlinesicherheit.gv.at/"),
        ],
    },
    "BE": {
        "name": "Belgium",
        "flag": "🇧🇪",
        "keywords": [
            "belgium", "belgique", "belgië", "belgie", "belgian", "belge",
            "belges", "brussels", "bruxelles", "brussel", "ccb", "safeonweb",
        ],
        "links": [
            ("CCB", "https://ccb.belgium.be/"),
            ("Safeonweb", "https://safeonweb.be/"),
        ],
    },
    "BG": {
        "name": "Bulgaria",
        "flag": "🇧🇬",
        "keywords": ["bulgaria", "bulgarie", "bulgarian", "bulgare", "sofia"],
        "links": [
            ("GovCERT Bulgaria", "https://www.govcert.bg/"),
        ],
    },
    "HR": {
        "name": "Croatia",
        "flag": "🇭🇷",
        "keywords": ["croatia", "croatie", "croatian", "croate", "zagreb"],
        "links": [
            ("CERT.hr", "https://www.cert.hr/"),
            ("ZSIS", "https://www.zsis.hr/"),
        ],
    },
    "CZ": {
        "name": "Czechia",
        "flag": "🇨🇿",
        "keywords": [
            "czechia", "czech republic", "tchéquie", "république tchèque",
            "czech", "tchèque", "prague", "praha", "brno",
        ],
        "links": [
            ("GovCERT.CZ", "https://www.govcert.cz/"),
            ("NÚKIB", "https://www.nukib.cz/"),
        ],
    },
    "DK": {
        "name": "Denmark",
        "flag": "🇩🇰",
        "keywords": [
            "denmark", "danemark", "danish", "danois", "copenhagen", "københavn",
        ],
        "links": [
            ("CFCS", "https://www.cfcs.dk/"),
            ("Sikkerdigital", "https://www.sikkerdigital.dk/"),
        ],
    },
    "EE": {
        "name": "Estonia",
        "flag": "🇪🇪",
        "keywords": ["estonia", "estonie", "estonian", "estonien", "tallinn"],
        "links": [
            ("CERT-EE", "https://www.cert.ee/"),
            ("RIA", "https://www.ria.ee/"),
        ],
    },
    "FI": {
        "name": "Finland",
        "flag": "🇫🇮",
        "keywords": [
            "finland", "finlande", "finnish", "finlandais", "helsinki",
        ],
        "links": [
            ("NCSC-FI", "https://www.kyberturvallisuuskeskus.fi/en"),
            ("Traficom", "https://www.traficom.fi/en"),
        ],
    },
    "FR": {
        "name": "France",
        "flag": "🇫🇷",
        "keywords": [
            "france", "french", "français", "francais", "paris",
        ],
        "links": [
            ("CERT-FR", "https://www.cert.ssi.gouv.fr/"),
            ("ANSSI", "https://cyber.gouv.fr/"),
        ],
    },
    "DE": {
        "name": "Germany",
        "flag": "🇩🇪",
        "keywords": [
            "germany", "allemagne", "deutschland", "german", "allemand",
            "berlin", "munich", "münchen",
        ],
        "links": [
            ("BSI", "https://www.bsi.bund.de/"),
            ("CERT-Bund", "https://wid.cert-bund.de/"),
            ("Heise Security", "https://www.heise.de/security/"),
        ],
    },
    "GR": {
        "name": "Greece",
        "flag": "🇬🇷",
        "keywords": ["greece", "grèce", "grece", "greek", "grec", "athens", "athènes"],
        "links": [
            ("GR-CERT (NIS)", "https://www.nis.gr/el/national-cert/"),
        ],
    },
    "HU": {
        "name": "Hungary",
        "flag": "🇭🇺",
        "keywords": ["hungary", "hongrie", "hungarian", "hongrois", "budapest"],
        "links": [
            ("NKI / SZTFH", "https://sztfh.hu/"),
        ],
    },
    "IE": {
        "name": "Ireland",
        "flag": "🇮🇪",
        "keywords": ["ireland", "irlande", "irish", "irlandais", "dublin"],
        "links": [
            ("NCSC Ireland", "https://www.ncsc.gov.ie/"),
        ],
    },
    "IT": {
        "name": "Italy",
        "flag": "🇮🇹",
        "keywords": [
            "italy", "italie", "italian", "italien", "rome", "milan", "milano",
        ],
        "links": [
            ("CSIRT Italia", "https://www.csirt.gov.it/"),
            ("Cybersecurity360", "https://www.cybersecurity360.it/"),
        ],
    },
    "LV": {
        "name": "Latvia",
        "flag": "🇱🇻",
        "keywords": ["latvia", "lettonie", "latvian", "letton", "riga"],
        "links": [
            ("CERT.LV", "https://cert.lv/"),
        ],
    },
    "LT": {
        "name": "Lithuania",
        "flag": "🇱🇹",
        "keywords": ["lithuania", "lituanie", "lithuanian", "lituanien", "vilnius"],
        "links": [
            ("NKSC", "https://www.nksc.lt/"),
        ],
    },
    "LU": {
        "name": "Luxembourg",
        "flag": "🇱🇺",
        "keywords": ["luxembourg", "luxemburg", "luxembourgish", "luxembourgeois"],
        "links": [
            ("CIRCL", "https://www.circl.lu/"),
            ("NC3", "https://www.nc3.lu/"),
        ],
    },
    "NL": {
        "name": "Netherlands",
        "flag": "🇳🇱",
        "keywords": [
            "netherlands", "nederland", "pays-bas", "holland", "dutch",
            "néerlandais", "amsterdam", "hague", "den haag",
        ],
        "links": [
            ("NCSC-NL", "https://www.ncsc.nl/"),
            ("Security.nl", "https://www.security.nl/"),
        ],
    },
    "NO": {
        "name": "Norway",
        "flag": "🇳🇴",
        "keywords": ["norway", "norvège", "norvege", "norwegian", "norvégien", "oslo"],
        "links": [
            ("NSM", "https://nsm.no/"),
        ],
    },
    "PL": {
        "name": "Poland",
        "flag": "🇵🇱",
        "keywords": [
            "poland", "pologne", "polish", "polonais", "warsaw", "warszawa",
            "kraków", "krakow",
        ],
        "links": [
            ("CERT Polska", "https://cert.pl/"),
            ("Niebezpiecznik", "https://niebezpiecznik.pl/"),
        ],
    },
    "PT": {
        "name": "Portugal",
        "flag": "🇵🇹",
        "keywords": ["portugal", "portuguese", "portugais", "lisbon", "lisbonne", "lisboa"],
        "links": [
            ("CNCS", "https://www.cncs.gov.pt/"),
        ],
    },
    "RO": {
        "name": "Romania",
        "flag": "🇷🇴",
        "keywords": ["romania", "roumanie", "romanian", "roumain", "bucharest", "bucuresti"],
        "links": [
            ("DNSC", "https://dnsc.ro/"),
        ],
    },
    "SK": {
        "name": "Slovakia",
        "flag": "🇸🇰",
        "keywords": ["slovakia", "slovaquie", "slovak", "slovaque", "bratislava"],
        "links": [
            ("SK-CERT", "https://www.sk-cert.sk/"),
        ],
    },
    "SI": {
        "name": "Slovenia",
        "flag": "🇸🇮",
        "keywords": ["slovenia", "slovénie", "slovenie", "slovenian", "slovène", "ljubljana"],
        "links": [
            ("SI-CERT", "https://www.cert.si/"),
        ],
    },
    "ES": {
        "name": "Spain",
        "flag": "🇪🇸",
        "keywords": ["spain", "espagne", "spanish", "espagnol", "madrid", "barcelona"],
        "links": [
            ("INCIBE-CERT", "https://www.incibe.es/"),
            ("CCN-CERT", "https://www.ccn-cert.cni.es/"),
        ],
    },
    "SE": {
        "name": "Sweden",
        "flag": "🇸🇪",
        "keywords": ["sweden", "suède", "suede", "swedish", "suédois", "stockholm"],
        "links": [
            ("CERT-SE", "https://www.cert.se/"),
        ],
    },
    "CH": {
        "name": "Switzerland",
        "flag": "🇨🇭",
        "keywords": [
            "switzerland", "suisse", "schweiz", "svizzera", "swiss", "zurich",
            "zürich",
        ],
        "links": [
            ("NCSC Switzerland", "https://www.ncsc.admin.ch/"),
            ("SWITCH", "https://www.switch.ch/"),
        ],
    },
    "GB": {
        "name": "United Kingdom",
        "flag": "🇬🇧",
        "keywords": [
            "united kingdom", "britain", "great britain", "england", "royaume-uni",
            "british", "britannique", "london", "uk",
        ],
        "links": [
            ("NCSC UK", "https://www.ncsc.gov.uk/"),
            ("The Register", "https://www.theregister.com/security/"),
        ],
    },
}

# Ta stack : Box (Cloud + Box Drive), Slack, Microsoft Teams, Outlook.
# « box » et « teams » nus sont trop ambigus en anglais (« black box », « security teams ») :
# ils ne sont retenus que sous forme de locutions, ou encadrés de gardes (voir RE_BOX_BARE).
STACK_PRODUCTS: dict[str, list[str]] = {
    "Box": [
        "box drive", "box.com", "box cloud", "box enterprise", "box shield",
        "box governance", "box platform", "box api", "box ai", "box inc",
    ],
    "Slack": ["slack", "slack connect", "slackbot", "salesforce slack"],
    "Teams": [
        "microsoft teams", "ms teams", "teams app", "teams chat", "teams meeting",
        "teams phone", "teams admin", "teams client",
    ],
    "Outlook": ["outlook", "outlook web app", "outlook.com", "exchange online", "owa"],
    # Parapluie de Outlook et Teams : très bavard, donc filtré par _stack_watch_item().
    "Microsoft 365": ["microsoft 365", "office 365", "m365", "o365"],
    # SIEM IBM : la qradar famille couvre SIEM, SOAR, EDR et Log Manager d'un seul motif.
    "QRadar": [
        "qradar", "qradar siem", "qradar soar", "qradar edr",
        "qradar log manager", "qradar on cloud", "ibm qradar",
    ],
    # Vidéosurveillance et contrôle d'accès sur site : un firmware de caméra est une porte.
    "Avigilon": [
        "avigilon", "avigilon unity", "avigilon video", "avigilon access control",
        "avigilon alta", "motorola avigilon",
    ],
}

# Ta stack + les produits critiques les plus exploités (liste inspirée de
# CVE_POC_monitor/known_object.yaml et des vendor advisories).
KEYWORDS_TARGETS = [
    # Microsoft / collaboration
    "microsoft exchange", "exchange", "office 365", "microsoft 365",
    "sharepoint", "entra id", "azure ad", "okta", "saml", "oauth",
    # Virtualisation / réseau / sécurité
    "vmware", "esxi", "vcenter", "citrix", "citrix adc", "netscaler",
    "fortinet", "fortios", "fortigate", "palo alto", "globalprotect",
    "check point", "checkpoint", "ivanti", "ivanti connect secure",
    "ssl-vpn",
    # Produits critiques
    "weblogic", "ofbiz", "geoserver", "tomcat", "confluence", "jenkins",
    "gitlab", "zabbix", "teamcity", "spring security", "solr",
    "apache http server", "dubbo", "coldfusion", "big-ip", "jira",
    "manageengine", "shiro", "harbor", "kafka ui", "moveit", "goanywhere",
    "cleo", "papercut", "solarwinds", "openclaw", "langflow", "n8n",
    "vllm", "cups",
    # ERP / middleware
    "sap netweaver", "sap commerce", "oracle e-business suite",
    # « aspera » seul : les titres écrivent souvent « Aspera Faspex » sans le préfixe IBM.
    "ibm websphere", "ibm maximo", "aspera", "qradar", "node.js", "nodejs",
    # Renseignement de menace IBM ; « xforce » couvre la graphie sans tiret.
    "x-force", "xforce",
    # Compromission de la chaîne CI : « supply chain » seul ne suffisait pas à faire remonter
    # l'affaire wfx, qui plafonnait à 3 points pour un seuil d'affichage de 5.
    "supply chain", "github actions",
    # Matériel et fournisseurs locaux. Avigilon (Motorola) : vidéosurveillance, zéro CVE au
    # NVD sur trente jours, mais un angle mort tant qu'aucun mot-clé ne le nomme.
    "amag", "symmetry", "securitas", "genetec", "avigilon", "voo", "ores",
    "anker", "solix", "tp-link", "tplink",
    # Acces distant d'entreprise : meme famille que Citrix, Ivanti et les SSL-VPN.
    "teamviewer",
]
# --- Périmètre éditable --------------------------------------------------------
# Ce qui décrit *ton* organisation sort du code : les pays de l'empreinte, les produits de
# ta stack et les fournisseurs que tu surveilles. La logique — scoring, seuils, listes de
# techniques — reste ici, parce qu'elle n'obéit pas au même besoin : on change un périmètre
# tous les mois, on change une formule de score une fois par an, et pas à la légère.
CONFIG_FILE = _env_str("CONFIG_FILE", "config.json")
_SECTIONS = ("countries", "stack", "targets")


class ConfigurationError(ValueError):
    """Configuration invalide : on s'arrête net plutôt qu'une rubrique qui disparaît."""


def charger_configuration(chemin: str | Path) -> dict:
    """Lit le fichier de périmètre, ou renvoie {} s'il n'existe pas."""
    fichier = Path(chemin)
    if not fichier.exists():
        return {}
    try:
        # utf-8-sig : Windows écrit fréquemment un BOM (PowerShell, Notepad « UTF-8 avec
        # BOM »), et json.loads le refuse. On l'accepte plutôt que d'imposer un format
        # d'encodage que personne ne choisit consciemment.
        return json.loads(fichier.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ConfigurationError(
            f"{fichier}: JSON invalide ligne {exc.lineno}, colonne {exc.colno} ({exc.msg})") from exc


def _texte(valeur, ou: str) -> str:
    if not isinstance(valeur, str) or not valeur.strip():
        raise ConfigurationError(f"{ou}: texte non vide attendu")
    return valeur.strip()


def _liste_textes(valeur, ou: str) -> list[str]:
    if not isinstance(valeur, list) or not valeur:
        raise ConfigurationError(f"{ou}: liste non vide attendue")
    return [_texte(element, f"{ou}[{index}]") for index, element in enumerate(valeur)]


def valider_configuration(brut: dict) -> dict:
    """Vérifie la forme avant toute fusion : mieux vaut refuser que dégrader en silence."""
    if not isinstance(brut, dict):
        raise ConfigurationError("la configuration doit être un objet JSON")
    inconnues = set(brut) - set(_SECTIONS)
    if inconnues:
        raise ConfigurationError(
            f"section inconnue : {', '.join(sorted(inconnues))} "
            f"(attendu : {', '.join(_SECTIONS)})")

    validee: dict = {}
    if "countries" in brut:
        pays = brut["countries"]
        if not isinstance(pays, dict):
            raise ConfigurationError("countries: objet attendu (code -> definition)")
        propres: dict = {}
        for code, definition in pays.items():
            if definition is None:      # suppression explicite d'un pays
                propres[code] = None
                continue
            ou = f"countries.{code}"
            if not isinstance(definition, dict):
                raise ConfigurationError(f"{ou}: objet attendu")
            manquants = {"flag", "name", "links", "keywords"} - set(definition)
            if manquants:
                raise ConfigurationError(
                    f"{ou}: champ(s) manquant(s) : {', '.join(sorted(manquants))}")
            liens = definition["links"]
            if not isinstance(liens, list) or not liens:
                raise ConfigurationError(f"{ou}.links: liste de [libelle, url] attendue")
            for index, lien in enumerate(liens):
                valide = (isinstance(lien, list) and len(lien) == 2
                          and all(isinstance(x, str) for x in lien)
                          and lien[1].startswith("https://"))
                if not valide:
                    raise ConfigurationError(
                        f"{ou}.links[{index}]: [libelle, url https] attendu")
            propres[code] = {
                "flag": _texte(definition["flag"], f"{ou}.flag"),
                "name": _texte(definition["name"], f"{ou}.name"),
                "links": [[lien[0], lien[1]] for lien in liens],
                "keywords": _liste_textes(definition["keywords"], f"{ou}.keywords"),
            }
        validee["countries"] = propres

    if "stack" in brut:
        stack = brut["stack"]
        if not isinstance(stack, dict):
            raise ConfigurationError("stack: objet attendu (nom -> liste de mots-clés)")
        validee["stack"] = {
            nom: (None if mots is None else _liste_textes(mots, f"stack.{nom}"))
            for nom, mots in stack.items()
        }

    if "targets" in brut:
        validee["targets"] = _liste_textes(brut["targets"], "targets")

    return validee


def appliquer_configuration(validee: dict) -> None:
    """Fusionne le périmètre validé dans les valeurs par défaut, **en place**.

    La fusion modifie les objets existants (clear/update) et ne les remplace pas : les
    regexes RE_COUNTRIES, RE_STACK et RE_TARGETS sont recompilées depuis ces mêmes objets
    par `_recompiler_perimetre()`, en fin de fonction — un appel à la main qui ajoutait une
    stack laissait sinon les regexes sur l'ancienne liste.
    """
    for code, definition in validee.get("countries", {}).items():
        if definition is None:
            COUNTRIES.pop(code, None)
        else:
            COUNTRIES[code] = definition
    for nom, mots in validee.get("stack", {}).items():
        if mots is None:
            STACK_PRODUCTS.pop(nom, None)
        else:
            STACK_PRODUCTS[nom] = mots
    if "targets" in validee:
        KEYWORDS_TARGETS.clear()
        KEYWORDS_TARGETS.extend(validee["targets"])
    _recompiler_perimetre()


def charger_perimetre() -> None:
    """Applique `CONFIG_FILE` et recompile les regexes du perimetre ; sans fichier, rien.

    Appelee au demarrage d'un run, **pas** a l'import : un `import veille` ne doit ni lire le
    disque ni echouer sur une configuration (S-17). Un fichier invalide echoue donc la ou le
    run peut le rapporter, et les tests peuvent importer le module sans preparer un dossier.
    L'appel est idempotent : la meme configuration reappliquee redonne les memes listes.
    """
    chargee = charger_configuration(CONFIG_FILE)
    if chargee:
        appliquer_configuration(valider_configuration(chargee))

# Signaux d'exploitation : pondérés plus fort que la simple stack.
KEYWORDS_THREATS = [
    "rce", "remote code execution", "arbitrary code execution", "execute arbitrary code",
    "lpe", "privilege escalation", "privesc",
    "auth bypass", "authentication bypass", "deserialization", "path traversal",
    "command injection", "sql injection", "ssrf", "xxe", "supply chain",
    "dependency confusion", "poc", "proof of concept", "n-day",
    "double extortion", "raas", "initial access broker", "infostealer",
    "exfiltration", "bec", "business email compromise", "quishing",
    "aitm", "evilginx", "token theft", "session hijacking", "mfa fatigue",
    "pass-the-cookie", "golden ticket", "kerberoasting",
]
# Groupes APT / cybercriminels : nom canonique -> alias utilisés par les médias.
ACTORS_MAP = {
    "APT41": ["apt41", "double dragon", "winnti", "barium", "bronze atlas"],
    "APT10": ["apt10", "stone panda", "menupass", "cloud hopper"],
    "APT40": ["apt40", "bronze mohawk", "gadolinium", "temp.periscope"],
    "Volt Typhoon": ["volt typhoon", "bronze silhouette", "vanguard panda"],
    "Salt Typhoon": ["salt typhoon", "ghost emperor", "famoussparrow"],
    "APT31": ["apt31", "zirconium", "judgment panda", "hurricane panda"],
    "APT29": ["apt29", "cozy bear", "midnight blizzard", "nobelium", "the dukes"],
    "APT28": ["apt28", "fancy bear", "forest blizzard", "sofacy", "strontium"],
    "Sandworm": ["sandworm", "seashell blizzard", "voodoo bear", "notpetya"],
    "Turla": ["turla", "uroburos", "venomous bear", "waterbug", "snake malware"],
    "Killnet": ["killnet", "kill net"],
    "Lazarus": ["lazarus", "hidden cobra", "apt38", "zinc"],
    "Kimsuky": ["kimsuky", "thallium", "velvet chollima", "black banshee"],
    "ScarCruft": ["scarcruft", "apt37", "reaper", "group123"],
    "APT33": ["apt33", "elfin", "refined kitten", "holmium"],
    "APT34": ["apt34", "oilrig", "helix kitten", "crambus"],
    "Charming Kitten": ["charming kitten", "apt35", "mint sandstorm", "phosphorus"],
    "MuddyWater": ["muddywater", "mango sandstorm", "mercury", "static kitten"],
    "LockBit": ["lockbit", "lockbit 3", "lockbit black"],
    "ALPHV/BlackCat": ["alphv", "blackcat", "noberus"],
    "Cl0p": ["cl0p", "clop", "ta505"],
    "REvil": ["revil", "sodinokibi", "gold southfield"],
    "Scattered Spider": ["scattered spider", "unc3944", "0ktapus", "muddled libra"],
    "FIN7": ["fin7", "carbanak", "navigator group"],
}
KEYWORDS_ACTORS = [alias for aliases in ACTORS_MAP.values() for alias in aliases]

# MITRE ATT&CK : identifiant -> termes de détection. Sert à l'affichage (et non au score,
# pour ne pas doubler avec KEYWORDS_THREATS).
TTP_MAP = {
    "T1566": ["phishing", "spear-phishing", "spearphish", "hameçonnage"],
    "T1190": ["exploit public-facing", "rce", "remote code execution", "sql injection", "sqli"],
    "T1195": ["supply chain", "dependency confusion", "third-party"],
    "T1078": ["credential stuffing", "password spray", "account takeover", "valid accounts"],
    "T1003": ["mimikatz", "lsass", "credential dump", "ntlm hash"],
    "T1055": ["process injection", "dll injection", "hollowing", "reflective"],
    "T1071": ["cobalt strike", "beaconing", "command and control", "c2"],
    "T1486": ["ransomware", "lockbit", "blackcat", "alphv", "clop", "rançongiciel"],
    "T1498": ["ddos", "denial of service", "botnet attack"],
    "T1485": ["wiper", "data destruction", "disk wipe", "destructive"],
}
# Volontairement absents : "windows", "linux", "teams", "azure" (présents dans trop d'articles,
# le marqueur 🎯 perdrait son sens), et "ransomware" (déjà pondéré par RE_RANSOM et signalé par 🔥 :
# sinon chaque entrée Ransomware.live recevrait aussi 🎯 et un double comptage).

# MITRE ATLAS (Adversarial Threat Landscape for AI Systems), version 2026.11, Apache 2.0.
# Reference epinglee : https://github.com/mitre-atlas/atlas-data (dist/v6/ATLAS-2026.11.yaml).
# Sous-ensemble de techniques et termes servant uniquement a l'affichage des fiches Orca :
# une heuristique de mots-cles, jamais utilisee pour le score, et pas une attribution d'ATLAS.
ATLAS_VERSION = "2026.11"
ATLAS_TECHNIQUES = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0070": "RAG Poisoning",
    "AML.T0020": "Training Data Poisoning",
    "AML.T0010": "Supply Chain Compromise",
    "AML.T0110": "AI Agent Tool Poisoning",
    "AML.T0080": "AI Agent Context Poisoning",
    "AML.T0088": "Generate Deepfakes",
    "AML.T0109": "AI Supply Chain Rug Pull",
    "AML.T0055": "Unsecured Credentials",
    "AML.T0105": "Escape to Host",
    "AML.T0052": "Phishing",
    "AML.T0090": "OS Credential Dumping",
    "AML.T0061": "LLM Prompt Self-Replication",
    "AML.T0113": "Steal Web Session Cookie",
    "AML.T0043": "Craft Adversarial Data",
}
ATLAS_MAP = {
    "AML.T0051": ["prompt injection", "indirect prompt injection",
                  "direct prompt injection", "prompt-injection"],
    "AML.T0054": ["jailbreak", "jailbreaking", "jailbroken", "jailbreaks"],
    "AML.T0070": ["rag poisoning", "poisoned rag", "rag contamination"],
    "AML.T0020": ["training data poisoning", "data poisoning", "dataset poisoning",
                  "poisoned training data"],
    "AML.T0010": ["supply chain", "supply-chain", "dependency confusion",
                  "typosquatting", "typosquat"],
    "AML.T0110": ["tool poisoning", "poisoned tool", "tool description poisoning"],
    "AML.T0080": ["context poisoning", "memory poisoning", "poisoned memory"],
    "AML.T0088": ["deepfake", "deepfakes", "deep fake"],
    "AML.T0109": ["rug pull", "rug-pull"],
    "AML.T0055": ["hardcoded credentials", "hard-coded credentials", "exposed credentials",
                  "plaintext credentials", "plaintext secrets"],
    "AML.T0105": ["escape to host", "container escape", "sandbox escape"],
    "AML.T0052": ["phishing"],
    "AML.T0090": ["credential dump", "lsass", "mimikatz"],
    "AML.T0061": ["self-replicating prompt", "self-replicating prompts",
                  "prompt worm", "prompt worms"],
    "AML.T0113": ["session cookie theft", "steal session cookies", "session token theft"],
    "AML.T0043": ["adversarial example", "adversarial input", "adversarial perturbation"],
}


def _pattern(words: list[str]) -> re.Pattern:
    return re.compile(r"\b(?:" + "|".join(re.escape(w) for w in words) + r")\b", re.IGNORECASE)


RE_COUNTRIES = {code: _pattern(info["keywords"]) for code, info in COUNTRIES.items()}
RE_TARGETS = _pattern(KEYWORDS_TARGETS)
RE_THREATS = _pattern(KEYWORDS_THREATS)
RE_ACTORS = _pattern(KEYWORDS_ACTORS)
RE_ACTORS_MAP = {name: _pattern(aliases) for name, aliases in ACTORS_MAP.items()}
RE_TTP_MAP = {tid: _pattern(terms) for tid, terms in TTP_MAP.items()}
RE_ATLAS = {tid: _pattern(terms) for tid, terms in ATLAS_MAP.items()}
RE_STACK = {name: _pattern(words) for name, words in STACK_PRODUCTS.items()}
# « box » nu : refusé après « black » et devant « office / model / set / cutter / plot / art ».
RE_BOX_BARE = re.compile(
    r"(?<!black )\bbox\b(?!\s?(?:office|model|set|cutter|plot|art)\b)", re.IGNORECASE)


def _recompiler_perimetre() -> None:
    """Recalcule les regexes qui derivent du perimetre, apres une configuration."""
    global RE_COUNTRIES, RE_TARGETS, RE_STACK
    RE_COUNTRIES = {code: _pattern(info["keywords"]) for code, info in COUNTRIES.items()}
    RE_TARGETS = _pattern(KEYWORDS_TARGETS)
    RE_STACK = {name: _pattern(words) for name, words in STACK_PRODUCTS.items()}


def detect_actors(text: str) -> tuple[str, ...]:
    return tuple(name for name, pattern in RE_ACTORS_MAP.items() if pattern.search(text))


def detect_ttps(text: str) -> tuple[str, ...]:
    return tuple(tid for tid, pattern in RE_TTP_MAP.items() if pattern.search(text))


def detect_atlas(text: str) -> tuple[str, ...]:
    """Techniques MITRE ATLAS citees par le texte (mots-cles, pour l'affichage Orca seulement)."""
    return tuple(tid for tid, pattern in RE_ATLAS.items() if pattern.search(text))


def detect_countries(text: str) -> tuple[str, ...]:
    """Pays de l'empreinte IBM cités dans le texte, dans l'ordre de COUNTRIES."""
    return tuple(code for code, pattern in RE_COUNTRIES.items() if pattern.search(text))


# Etudes de marche (« Cybersecurity Outlook 2027 », « Threat Outlook ») : « outlook » y designe un
# pronostic, pas le client mail. On neutralise ces tournures avant la detection de stack.
RE_STACK_NOISE = re.compile(
    r"\b(?:cyber\s?security|security|threats?|technology|industry|market|it|ransomware|risk)"
    r"\s+outlook\b"
    r"|\boutlook\s+20\d\d\b",
    re.IGNORECASE,
)


def detect_stack(text: str) -> tuple[str, ...]:
    """Produits de ta stack cités dans le texte (Box, Slack, Teams, Outlook)."""
    text = RE_STACK_NOISE.sub(" ", text)
    found = [name for name, pattern in RE_STACK.items() if pattern.search(text)]
    if "Box" not in found and RE_BOX_BARE.search(text):
        found.insert(0, "Box")
    return tuple(found)

# --- Score de criticité --------------------------------------------------------
CRITICAL_THRESHOLD = 10    # 🔴
IMPORTANT_THRESHOLD = 5    # 🟠 ; en dessous : aucune pastille (une pastille verte laisserait croire "sans danger")

# Couverture croisée : trois sources indépendantes qui reparlent de la même CVE le même jour
# valent mieux qu'un âge. C'est l'indice d'une exploitation en masse, pas d'un vestige.
CORROBORATION_MIN = _env_int("CORROBORATION_MIN", 3, 2)
# Un blog peut se taire deux mois sans etre en panne ; un avis, non.
SEUIL_SILENCE_BLOG = _env_int("SEUIL_SILENCE_BLOG", 45, 7)
CORROBORATION_BONUS = _env_int("CORROBORATION_BONUS", 3, 0)
#: Deux sources *fortes* (NVD + GitHub) suffisent pour un signal ; trois pour le plein.
CORROBORATION_BONUS_DEUX = _env_int("CORROBORATION_BONUS_DEUX", 2, 0)
#: Une source est « forte » a partir de ce poids : NVD, GitHub, KEV, CERT et PSIRT.
POIDS_SOURCE_FORTE = _env_int("POIDS_SOURCE_FORTE", 3, 1)
SCORE_FANTOME_VERSION = 1
CATEGORIES_SCORE_FANTOME = (
    "exploitation", "epss", "gravite", "zero_jour", "rancon", "impact", "campagne",
    "cve", "menace", "acteur", "pays", "cible", "pile", "fuite", "contexte",
    "fiabilite_source", "corroboration",
)

# Pays de proximite immediate : Benelux et France, la ou se trouve le siege. Une mention de ces
# pays pese plus lourd que le reste de l'empreinte IBM, victimes ransomware comprises.
HOME_COUNTRIES = ("BE", "LU", "NL", "FR")
# Abaisse de 6 a 5 apres mesure sur 1346 articles reels : une CVE sur un produit suivi vaut deja
# 5 (3 + 2), et ces articles ressortaient sans marque. Effet : 143 -> 176 pastilles (11 % -> 13 %).

# Identifiant CVE : au moins 4 chiffres à la fin (format officiel). Les médias écrivent parfois
# le tiret avec un caractère typographique (‐ ‑ ‒ – — −) : on l'accepte et on le normalise.
_HYPHEN = r"[-\u2010-\u2015\u2212]"
RE_CVE = re.compile(rf"CVE{_HYPHEN}\d{{4}}{_HYPHEN}\d{{4,}}", re.IGNORECASE)
RE_TYPO_HYPHENS = re.compile(r"[\u2010-\u2015\u2212]")
RE_ZERO_DAY = re.compile(r"\b(?:zero[- ]?days?|0[- ]?days?)\b|jour[- ]z[ée]ro", re.IGNORECASE)
RE_RANSOM = re.compile(r"ransomware|ran[cç]ongiciel", re.IGNORECASE)
# « in the wild » nu était trop large : « not exploited in the wild » prenait +5.
# Les \b évitent aussi « inexploitée » et « inactive exploitation ».
RE_EXPLOITED = re.compile(
    r"\bactively exploited|\bactive(?:ly)? exploit|\bexploited in (?:the wild|attacks)|"
    r"\bexploitation (?:active|dans la nature)|\bactivement exploit|"
    r"\bexploit[ée]e?s? (?:activement|dans la nature)",
    re.IGNORECASE,
)
# Campagne active (⚡) : volontairement sans "campaign" ni "widespread" seuls ("phishing campaign"
# apparaît tous les jours). On garde des expressions qui impliquent une exploitation en cours.
RE_CAMPAIGN = re.compile(
    r"mass[- ]exploitation|exploitation (?:massive|de masse)|attack wave|vague d.attaques|"
    r"botnet|mirai|(?:scan|scanning) activity|widespread (?:exploitation|attacks?)|"
    r"(?:ongoing|active|large[- ]scale|massive) (?:attack )?campaign|"
    r"campagne (?:active|en cours|massive)",
    re.IGNORECASE,
)

# Négation immédiate : « not exploited », « aucune exploitation », « pas de ransomware »...
RE_NEGATION = re.compile(
    r"\b(?:not(?!\s+(?:only|just))|no|never|aucun(?:e)?|"
    r"pas(?!\s+(?:seulement|uniquement))|sans|non(?!\s+seulement))"
    r"\s+(?:\w+\s+){0,4}$",
    re.IGNORECASE,
)


def _positive(pattern: re.Pattern, text: str) -> bool:
    """Vrai si au moins une occurrence du motif n'est pas immédiatement niée."""
    for m in pattern.finditer(text):
        before = text[max(0, m.start() - 60):m.start()]
        if not RE_NEGATION.search(before):
            return True
    return False


def severity_badge(score: int) -> str:
    if score >= CRITICAL_THRESHOLD:
        return "🔴"
    if score >= IMPORTANT_THRESHOLD:
        return "🟠"
    return ""


# Fuites de donnees : categorie a part entiere, distincte des vulnerabilites. Sans ces motifs, un
# vol de plusieurs millions de comptes ne declenchait rien du tout (score 0 sur des titres reels).
RE_BREACH = re.compile(
    r"\b(?:"
    r"data\s+breach"
    r"|(?:data|records|customers?|accounts?|patients?|credentials?)\s+(?:breached|leaked|exposed|stolen)"
    r"|breach(?:ed)?\s+(?:data|records|accounts|customers)"
    r"|leak(?:ed|s)?\s+(?:data|database|credentials|records|source\s+code)"
    r"|(?:data|database)\s+leak"
    r"|records\s+exposed"
    r"|(?:key|keys|token|tokens|password|passwords|secret|secrets)\s+(?:leaked|exposed|stolen)"
    r"|millions?\s+of\s+(?:records|accounts|customers|users)"
    r"|fuite\s+de\s+donn\w*"
    r")\b",
    re.IGNORECASE,
)

# L'echelle est ce qui separe une fuite ordinaire d'un incident majeur.
RE_BREACH_SCALE = re.compile(
    r"\b(?:"
    r"\d[\d.,\s]*\s*(?:million|milliard|thousand)\b"
    r"|millions?|milliards?|billions?"
    r"|(?:records|patients|accounts|customers|comptes|utilisateurs)\b"
    r")",
    re.IGNORECASE,
)


# Identifiants debloques : au moins aussi grave qu'une fuite massive de donnees personnelles.
RE_CRED_LEAK = re.compile(
    r"\b(?:master\s+key|api\s+key|private\s+key|credentials?|tokens?|passwords?)"
    r"\s+(?:leaked|exposed|stolen)",
    re.IGNORECASE,
)


def _breach_bonus(text: str) -> int:
    """+5 pour une fuite, +3 de plus si des personnes sont touchees ou des identifiants debloques.
    Plafond volontaire a 8 : une fuite ne doit jamais suffire a declencher l'alerte immediate,
    qui reste reservee aux exploitations."""
    if not RE_BREACH.search(text):
        return 0
    if RE_BREACH_SCALE.search(text) or RE_CRED_LEAK.search(text):
        return 8
    return 5


# Impact de masse : un titre sans CVE qui annonce des millions de machines touchees n'est pas un
# article anodin. Volontairement modeste (+3) pour ne pas confondre avec du marketing.
RE_MASS_IMPACT = re.compile(
    r"\b(?:millions?|thousands?|centaines de milliers)\s+"
    r"(?:of\s+)?(?:sites?|servers?|devices?|users?|machines?|routers?|organi[sz]ations?|sites web)\b",
    re.IGNORECASE,
)


def signaux_du_texte(text: str) -> dict[str, int]:
    """Décompose le socle texte en catégories additives, sans changer les seuils.

    C'est la source des signaux du score réel comme du score fantôme : les mêmes regex,
    les mêmes négations et les mêmes bornes sont lues une seule fois.
    """
    signaux: dict[str, int] = {}
    if RE_CVE.search(text):
        signaux["cve"] = 3
    if _positive(RE_ZERO_DAY, text):
        signaux["zero_jour"] = 4
    if _positive(RE_RANSOM, text):
        signaux["rancon"] = 3
    if _positive(RE_EXPLOITED, text):
        # 6 et non 5 : « exploite activement » suffit a meriter une pastille a lui seul. A 5, ces
        # titres tombaient un point sous le seuil et ressortaient sans marque (constate sur 7
        # articles reels : PHP2Shell, Drupal, ASA/FTD, VeloCloud).
        signaux["exploitation"] = 6
    fuite = _breach_bonus(text)
    if fuite:
        signaux["fuite"] = fuite
    if RE_MASS_IMPACT.search(text):
        signaux["impact"] = 3
    if _positive(RE_CAMPAIGN, text):
        signaux["campagne"] = 3
    if _positive(RE_THREATS, text):
        signaux["menace"] = 3
    if RE_ACTORS.search(text):
        signaux["acteur"] = 2
    countries = detect_countries(text)
    if countries:
        # Benelux et France pesent plus lourd qu'une simple mention d'un autre pays de l'empreinte,
        # et l'UE est traitee comme le siege : elle reste au niveau haut.
        signaux["pays"] = 3 if (
            any(c in HOME_COUNTRIES for c in countries) or "EU" in countries) else 1
    if detect_stack(text):
        signaux["pile"] = 2   # un article qui concerne directement ta stack pèse plus lourd
    if RE_TARGETS.search(text):
        signaux["cible"] = 2
    return signaux


def compute_criticality(text: str) -> tuple[int, str]:
    score = sum(signaux_du_texte(text).values())
    return score, severity_badge(score)


def enrichment_bonus(epss: float | None, cvss: float | None) -> int:
    """Points ajoutés une fois EPSS (probabilité d'exploitation) et CVSS (gravité) connus."""
    bonus = 0
    if epss is not None:
        if epss >= 0.5:
            bonus += 4
        elif epss >= 0.1:
            bonus += 2
    if cvss is not None:
        if cvss >= 9.0:
            bonus += 2
        elif cvss >= 7.0:
            bonus += 1
    return bonus


def extract_cves(text: str) -> set[str]:
    """CVE distinctes, normalisées (tiret ASCII, majuscules)."""
    return {RE_TYPO_HYPHENS.sub("-", m).upper() for m in RE_CVE.findall(text)}


# --- Filtre de pertinence ------------------------------------------------------
# Appliqué uniquement aux sources généralistes marquées "filter": True dans RSS_SOURCES.
# Volontairement LARGE (on préfère un article en trop qu'une faille ou une attaque manquée).
# Un article est gardé si son titre, son résumé ou ses catégories contiennent l'un de ces termes.
RE_FILTER_ROOTS = re.compile(
    r"vuln|faille|flaw|exploit(?!ation)|zero[- ]?day|0[- ]?day|cyber|hack|pirat|malware|malveill|"
    r"ransom|ran[cç]on|phishing|hame[cç]on|spyware|trojan|cheval de troie|botnet|backdoor|"
    r"porte d[ée]rob|rootkit|ver informatique|virus|stealer|keylogger|ddos|d[ée]ni de service|"
    r"breach|leak|fuite|violation de donn|vol de donn|attack|attaqu|intrusion|compromis|"
    r"compromised|exfiltrat|s[ée]cur|correctif|espionn|spying|usurpation|arnaque|scam|fraud|spoof|"
    r"credential|identifiant|mot de passe|password|authenti|chiffrement|encrypt|firewall|"
    r"pare-feu|dark ?web|darknet|sabotage|deepfake|rgpd|gdpr|pentest|bug bounty|"
    r"prompt injection|jailbreak|model extraction|guardrail",
    re.IGNORECASE,
)
# Termes courts : correspondance sur mots entiers pour éviter les faux positifs
# (ex. "nist" dans "administration", "dos" dans "dossier").
RE_FILTER_WORDS = _pattern([
    "apt", "rce", "xss", "sqli", "csrf", "ssrf", "mfa", "2fa", "ioc", "edr", "vpn",
    "cve", "cert", "cisa", "anssi", "nist", "patch", "patches", "worm", "wiper", "dos", "c2",
])


def _sans_balises(texte: str) -> str:
    """Retire les balises HTML en temps lineaire (un `<` isole ne declenche pas de backtracking)."""
    return re.sub(r"<[^<>]*>", " ", texte)


def _entry_text(entry) -> str:
    """Titre + résumé (sans HTML) + contenu + catégories de l'article."""
    parts = [entry.get("title") or "", entry.get("summary") or ""]
    for block in entry.get("content") or []:
        if isinstance(block, dict):
            parts.append(block.get("value") or "")
    parts += [t.get("term", "") for t in (entry.get("tags") or []) if hasattr(t, "get")]
    raw = " ".join(p for p in parts if p)
    return html.unescape(_sans_balises(raw))[:20_000]


def _short_text(entry) -> str:
    """Titre + résumé + catégories (sans le corps complet) : base du scoring et des CVE.

    Un article long qui cite 15 vieilles CVE ou mentionne « ransomware » en passant
    ne doit pas passer 🔴 ; le filtre de pertinence, lui, garde le texte complet.
    """
    parts = [entry.get("title") or "", entry.get("summary") or ""]
    parts += [t.get("term", "") for t in (entry.get("tags") or []) if hasattr(t, "get")]
    raw = " ".join(p for p in parts if p)
    return html.unescape(_sans_balises(raw))[:3_000]


RE_COMMERCIAL = re.compile(
    r"\b(?:black\s?friday|cyber\s?monday|prime\s?day|promo(?:tion)?\s?code|coupon|"
    r"best\s+deal|deal\s+of\s+the\s+day|\d{1,2}\s?%\s?(?:off|de\s+réduction)|"
    r"price\s+drop|buy\s+now|free\s+shipping|robot\s+vacuum|aspirateur|"
    r"vente\s+flash|soldes)\b",
    re.IGNORECASE)


_ECRITURES = (
    ("el", re.compile(r"[\u0370-\u03ff\u1f00-\u1fff]")),
    ("ja", re.compile(r"[\u3040-\u30ff]")),
    ("zh", re.compile(r"[\u4e00-\u9fff]")),
    ("ko", re.compile(r"[\uac00-\ud7af]")),
    ("ru", re.compile(r"[\u0400-\u04ff]")),
    ("ar", re.compile(r"[\u0600-\u06ff]")),
    ("he", re.compile(r"[\u0590-\u05ff]")),
)

_DIACRITIQUES = (
    ("pt", re.compile(r"[ãõ]")),
    ("es", re.compile(r"[ñ¿¡]")),
    ("de", re.compile(r"[ßäöü]")),
    ("fr", re.compile(r"[èêàçœ]")),
    ("it", re.compile(r"[ìòù]")),
)

#: Mots-outils discriminants. Volontairement peu nombreux et sans terme ambigu avec l'anglais.
_LANGUE_MOTS = {
    "fr": frozenset({"les", "des", "une", "aux", "avec", "pour", "dans", "sur", "est",
                       "le", "la", "et", "du", "victime", "attaque"}),
    "es": frozenset({"los", "las", "una", "del", "para", "por", "que", "con"}),
    "pt": frozenset({"uma", "não", "com", "para", "dos", "das", "pelo", "sofre",
                       "ataque", "cibernético"}),
    "it": frozenset({"gli", "una", "della", "con", "per", "che", "dei"}),
    "de": frozenset({"der", "die", "das", "und", "mit", "für", "eine", "nicht"}),
    "nl": frozenset({"het", "een", "van", "met", "voor", "niet", "dat"}),
    "sl": frozenset({"tudi", "ter", "pri", "zaradi", "lahko", "na", "za", "je", "napad"}),
}


def detecter_langue(titre: str) -> str | None:
    """Langue probable d'un titre, ou None s'il est anglais ou indécidable.

    Deux signaux, dans cet ordre : l'écriture (grec, japonais, chinois, coréen, cyrillique,
    arabe, hébreu) qui ne laisse aucun doute, puis les mots-outils et les diacritiques pour les
    langues latines. Aucun dictionnaire complet : il s'agit de dire au lecteur qu'un titre est
    étranger, pas de le traduire.
    """
    for code, motif in _ECRITURES:
        if motif.search(titre):
            return code
    minuscule = titre.lower()
    for code, motif in _DIACRITIQUES:
        if motif.search(minuscule):
            return code
    mots = re.findall(r"[a-zà-ÿ]+", minuscule)
    if len(mots) < 3:
        return None
    scores = {code: sum(1 for mot in mots if mot in locutions)
              for code, locutions in _LANGUE_MOTS.items()}
    meilleur = max(scores, key=lambda code: scores[code])
    return meilleur if scores[meilleur] >= 2 else None


def is_relevant(text: str) -> bool:
    if RE_COMMERCIAL.search(text):
        return False   # une promotion n'est pas une information de veille
    return bool(RE_FILTER_ROOTS.search(text) or RE_FILTER_WORDS.search(text))


# Traduction locale des titres d'avis. Chaque CERT national suit une formule fixe (« Kwetsbaarheid
# verholpen in X », « Podatność w oprogramowaniu X », « Risolte vulnerabilità in X »), donc un
# simple remplacement de locutions suffit. Aucune API, aucun quota, aucune dépendance — et le nom
# du produit reste intact. Les locutions longues passent en premier pour ne pas être tronquées par
# une plus courte.
_TRADUCTIONS: dict[str, dict[str, str]] = {
    "de": {
        "[NEU]": "[NEW]", "[UPDATE]": "[UPDATED]", "[UNGEPATCHT]": "[UNPATCHED]",
        "[kritisch]": "[critical]", "[hoch]": "[high]",
        "[mittel]": "[medium]", "[niedrig]": "[low]",
        "Kritische Sicherheitslücken": "Critical vulnerabilities",
        "Kritische Sicherheitslücke": "Critical vulnerability",
        "Weitere kritische Sicherheitslücke": "Another critical vulnerability",
        "Aktive Ausnutzung": "Active exploitation",
        "aktiv ausgenutzt": "actively exploited",
        "Updates verfügbar": "updates available",
        "Mehrere Schwachstellen ermöglichen": "Multiple vulnerabilities allow",
        "Mehrere Schwachstellen": "Multiple vulnerabilities",
        "Schwachstelle ermöglicht": "Vulnerability allows",
        "Schwachstelle in": "Vulnerability in",
        "Sicherheitslücken": "vulnerabilities",
        "Sicherheitslücke": "vulnerability",
        "Offenlegung von Informationen": "disclosure of information",
        "Preisgabe von Informationen": "exposure of information",
        "Umgehen von Sicherheitsvorkehrungen": "bypass of security controls",
        "Ausführen von beliebigem Code": "arbitrary code execution",
        "beliebigen Code ausführen": "execute arbitrary code",
        "Codeausführung": "code execution",
        "Privilegieneskalation": "privilege escalation",
        "Sicherheitsvorkehrungen": "security controls",
        "Cross-Site-Scripting": "cross-site scripting",
        "Schwachstellen": "vulnerabilities",
        "Schwachstelle": "vulnerability",
        "Denial of Service": "denial of service",
        "Manipulation von Dateien": "file manipulation",
        "Angreifer": "attackers",
        "ermöglicht": "allows",
        "Umgehen": "bypass",
        # Tournures des CERT autrichien et allemand, et de la presse allemande. Rien ici ne
        # transforme une attaque en exploitation : « attackieren » veut dire « attaquer », et
        # le traduire par « exploit » aurait donné six points de score a tout titre d'attaque.
        "Angriffswarnung": "attack warning",
        "Warnung vor Angriffen auf": "warning of attacks on",
        "Angriffswelle gegen": "attack wave against",
        "Angriffe gegen": "attacks against",
        "Angriffe auf": "attacks on",
        "Attacken auf": "attacks on",
        "nicht spezifizierten Angriff": "unspecified attack",
        "verwundbare Anwendungen": "vulnerable applications",
        "Hotfix verfügbar": "hotfix available",
        "wird attackiert": "is attacked",
        "werden attackiert": "are attacked",
        "wird aktiv ausgenutzt": "is actively exploited",
        "werden aktiv ausgenutzt": "are actively exploited",
        "Zero-Day-Lücke": "zero-day flaw",
        "Kritische Lücke": "critical flaw",
        "Lücken in": "flaws in",
        "Lücke in": "flaw in",
        "Lücke": "flaw",
        "Sicherheitsprobleme": "security issues",
        "Jetzt patchen!": "Patch now!",
        "Installationen": "installations",
        "weiterer Frameworks": "other frameworks",
        "Lösungen": "solutions",
        "auf Basis": "based on",
        "attackiert": "attacked",
        "attackieren": "attack",
        "betrifft": "affects",
        "entdeckt": "discovered",
        # Connecteurs, avec espaces pour ne pas casser un nom de produit (« Juniper und Cisco »).
        " und ": " and ",
        " für ": " for ",
        " mit ": " with ",
    },
    "fr": {
        "Multiples vulnérabilités dans les produits": "Multiple vulnerabilities in",
        "Multiples vulnérabilités dans": "Multiple vulnerabilities in",
        "Vulnérabilités dans les produits": "Vulnerabilities in",
        "Vulnérabilité dans les produits": "Vulnerability in",
        "Multiples vulnérabilités": "Multiple vulnerabilities",
        "Vulnérabilités": "Vulnerabilities",
        "Vulnérabilité": "Vulnerability",
        "vulnérabilités": "vulnerabilities",
        "vulnérabilité": "vulnerability",
        " dans les produits ": " in ",
        " dans ": " in ",
        "Alerte": "Alert",
        "Avis": "Advisory",
    },
    "nl": {
        "Kwetsbaarheden verholpen in": "Vulnerabilities fixed in",
        "Kwetsbaarheid verholpen in": "Vulnerability fixed in",
        "Kwetsbaarheden": "Vulnerabilities",
        "Kwetsbaarheid": "Vulnerability",
        "verholpen": "fixed",
        "-producten": " products",
        "producten": "products",
        " in ": " in ",
    },
    "pl": {
        "Podatności w oprogramowaniu": "Vulnerabilities in software",
        "Podatność w oprogramowaniu": "Vulnerability in software",
        "Podatności": "Vulnerabilities",
        "Podatność": "Vulnerability",
        "podatności": "vulnerabilities",
        "podatność": "vulnerability",
        "oprogramowaniu": "software",
    },
    "sl": {
        "Kritične ranljivosti v spletnem strežniku": "Critical vulnerabilities in web server",
        "Kritične ranljivosti v": "Critical vulnerabilities in",
        "Kritična ranljivost v": "Critical vulnerability in",
        "Kritične ranljivosti": "Critical vulnerabilities",
        "Kritična ranljivost": "Critical vulnerability",
        "ranljivosti": "vulnerabilities",
        "ranljivost": "vulnerability",
        "spletnem strežniku": "web server",
        " v ": " in ",
    },
    "sv": {
        "Allvarliga sårbarheter i": "Serious vulnerabilities in",
        "Allvarlig sårbarhet i": "Serious vulnerability in",
        "Kritiska sårbarheter i": "Critical vulnerabilities in",
        "Kritisk sårbarhet i": "Critical vulnerability in",
        "Allvarliga sårbarheter": "Serious vulnerabilities",
        "Allvarlig sårbarhet": "Serious vulnerability",
        "Kritiska sårbarheter": "Critical vulnerabilities",
        "Kritisk sårbarhet": "Critical vulnerability",
        "sårbarheter": "vulnerabilities",
        "sårbarhet": "vulnerability",
        "Uppmaning till": "Call for",
        "Patchtisdag": "Patch Tuesday",
        "veckobrev": "weekly newsletter",
        " i ": " in ",
    },
    "hr": {
        "KRITIČNE RANJIVOSTI": "CRITICAL VULNERABILITIES",
        "Kritične ranjivosti": "Critical vulnerabilities",
        "kritične ranjivosti": "critical vulnerabilities",
        "ranjivosti": "vulnerabilities",
        "ranjivost": "vulnerability",
        "[VAŽNO]": "[IMPORTANT]",
        "Sigurnosna ažuriranja": "Security updates",
        "sigurnosna ažuriranja": "security updates",
        "dostupna": "available",
        "Lažne": "Fake",
        "poruke": "messages",
        "upozorava": "warns",
        " za ": " for ",
    },
    "it": {
        "Risolte vulnerabilità in prodotti": "Vulnerabilities fixed in",
        "Rilevate vulnerabilità in prodotti": "Vulnerabilities found in",
        "Rilevata vulnerabilità in prodotti": "Vulnerability found in",
        "Rilevato sfruttamento attivo in rete della": "Active exploitation detected in the wild for",
        "Rilevato sfruttamento attivo in rete": "Active exploitation detected in the wild",
        "sfruttamento attivo in rete": "active exploitation in the wild",
        "Aggiornamenti di sicurezza per prodotti": "Security updates for",
        "Aggiornamenti di sicurezza per": "Security updates for",
        "Aggiornamenti di sicurezza": "Security updates",
        "Aggiornamento di sicurezza": "Security update",
        "Risolte vulnerabilità": "Vulnerabilities fixed",
        "Rilevate vulnerabilità": "Vulnerabilities found",
        "Rilevata vulnerabilità": "Vulnerability found",
        "Vulnerabilità in prodotti": "Vulnerabilities in",
        "vulnerabilità": "vulnerabilities",
        "Vulnerabilità": "Vulnerabilities",
        " in prodotti": " in",
        "Disponibile": "Available",
        "disponibile": "available",
        # Variantes minuscules : après un nom d'éditeur, le titre reprend en bas de casse
        # (« Adobe: aggiornamenti di sicurezza »). Les locutions longues passent d'abord, donc
        # ces entrées ne tronquent pas les formes capitalisées.
        "aggiornamenti di sicurezza per prodotti": "security updates for",
        "aggiornamenti di sicurezza": "security updates",
        "aggiornamento di sicurezza": "security update",
        "risolte vulnerabilità": "vulnerabilities fixed",
        "rilevate vulnerabilità": "vulnerabilities found",
        "rilevato sfruttamento attivo in rete": "active exploitation detected in the wild",
        "vulnerabilità in prodotti": "vulnerabilities in",
    },
    "no": {
        "Flere kritiske sårbarheter i": "Several critical vulnerabilities in",
        "To kritiske sårbarheter i": "Two critical vulnerabilities in",
        "Microsoft patchetirsdag": "Microsoft Patch Tuesday",
        "Oppdatert varsel:": "Updated advisory:",
        "Sikkerhetsoppdatering tilgjengelig for": "Security update available for",
        "Ny sårbarhet i": "New vulnerability in",
        "observert aktivt utnyttet": "observed actively exploited",
        "Aktivt utnyttelse av": "Active exploitation of",
        "kritiske sårbarheter": "critical vulnerabilities",
        "kritisk sårbarhet": "critical vulnerability",
        "aktivt utnyttet": "actively exploited",
        "sårbarheter": "vulnerabilities",
        "sårbarhet": "vulnerability",
        "tiltak mot": "measures against",
        "deler": "shares",
        " og ": " and ",
    },
    "hu": {
        # Restes fréquents après réécriture : substantifs techniques et mois.
        "futtatókörnyezet": "runtime",
        "rendszereket": "systems",
        "rendszer": "system",
        "termékeket": "products",
        "termékek": "products",
        "szoftvereket": "software",
        "szoftvert": "software",
        "szoftver": "software",
        "hűtésfelügyeleti": "refrigeration control",
        " és a ": " and ",
        " és ": " and ",
        "szeptemberben": "in September",
        "októberben": "in October",
        "novemberben": "in November",
        "decemberben": "in December",
        "januárban": "in January",
        "februárban": "in February",
        "márciusban": "in March",
        "áprilisban": "in April",
        "májusban": "in May",
        "júniusban": "in June",
        "júliusban": "in July",
        "augusztusában": "in August",
    },
    "sk": {
        # Le slovaque suit l'ordre sujet-verbe-objet : une table de mots suffit, contrairement
        # au hongrois. Les formes longues passent d'abord (tri par longueur décroissante).
        "Kritické zraniteľnosti": "Critical vulnerabilities",
        "Kritická zraniteľnosť": "Critical vulnerability",
        "kritické zraniteľnosti": "critical vulnerabilities",
        "kritická zraniteľnosť": "critical vulnerability",
        "VAROVANIE:": "WARNING:",
        "Varovanie:": "Warning:",
        "Útočníci aktívne zneužívajú": "Attackers actively exploit",
        "riadiace systémy": "control systems",
        "chladiarenské": "refrigeration",
        " v jadre ": " in the kernel ",
        "smerovačov": "routers",
        "zraniteľnosti": "vulnerabilities",
        "zraniteľnosť": "vulnerability",
        " a EE": " and EE",
        " v ": " in ",
    },
}

# Les mois apparaissent en clair dans les titres CERT-FR (« 17 novembre 2026 ») et CSIRT Italia
# (« ottobre 2026 ») : sans eux, la traduction laisserait une date à moitié française.
_MOIS: dict[str, dict[str, str]] = {
    "fr": {"janvier": "January", "février": "February", "mars": "March", "avril": "April",
           "mai": "May", "juin": "June", "juillet": "July", "août": "August",
           "septembre": "September", "octobre": "October", "novembre": "November",
           "décembre": "December"},
    "it": {"gennaio": "January", "febbraio": "February", "marzo": "March", "aprile": "April",
           "maggio": "May", "giugno": "June", "luglio": "July", "agosto": "August",
           "settembre": "September", "ottobre": "October", "novembre": "November",
           "dicembre": "December"},
    "de": {"Januar": "January", "Februar": "February", "März": "March", "Mai": "May",
           "Juni": "June", "Juli": "July", "Oktober": "October", "Dezember": "December"},
}

_TERMES = {langue: tuple(sorted(table.items(), key=lambda kv: -len(kv[0])))
           for langue, table in _TRADUCTIONS.items()}

# Certaines langues placent le produit au milieu de la phrase : « Riasztás az NGINX kritikus
# sérülékenységeiről » signifie « Alerte sur les vulnérabilités critiques de NGINX ». Aucune
# substitution de mots ne peut réordonner cela, d'où des motifs qui capturent le produit et le
# replacent dans un gabarit anglais. Les motifs sont essayés avant la table de locutions.
_MOTIFS: dict[str, list[tuple[str, str]]] = {
    "hu": [
        # Les motifs spécifiques passent avant les génériques : « X-t érintő sérülékenységről »
        # doit être reconnu avant « X sérülékenységről », sinon la fin de phrase reste hongroise.
        # La CVE intercalée (« … rendszert érintő CVE-… sérülékenységről ») passe en tête.
        (r"^Riasztás (?:az|a) (.+?) rendszert érintő (CVE-\d{4}-\d+) sérülékenységről$",
         "Alert: vulnerability {1} affecting {0}"),
        (r"^Riasztás (?:az|a) (.+?) kritikus sérülékenységeiről$",
         "Alert: critical vulnerabilities in {0}"),
        (r"^Riasztás (?:az|a) (.+?) kritikus sérülékenységéről$",
         "Alert: critical vulnerability in {0}"),
        (r"^Riasztás (?:az|a) (.+?)(?:-t)? érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0}"),
        (r"^Riasztás (?:az|a) (.+?)(?:-t)? érintő sérülékenységről$",
         "Alert: vulnerability affecting {0}"),
        # Variante sans article : « Riasztás Check Point Security Management Server-t érintő … ».
        (r"^Riasztás (.+?)(?:-t)? érintő sérülékenységről$",
         "Alert: vulnerability affecting {0}"),
        (r"^Riasztás (?:az|a) (.+?) sérülékenységről$", "Alert: vulnerability in {0}"),
        (r"^Riasztás (.+?) rendszereket érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0} systems"),
        (r"^Riasztás (.+?) rendszert érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0}"),
        # « … szoftvereket érintő sérülékenységekről » : le produit précède « szoftverek ».
        (r"^Riasztás (.+?) szoftvereket érintő sérülékenységekről$",
         "Alert: vulnerabilities affecting {0} software"),
        (r"^Riasztás (.+?) szoftvert érintő sérülékenységről$",
         "Alert: vulnerability affecting {0} software"),
        # « Microsoft szoftverek 2026 szeptemberben javított sérülékenységeiről ».
        (r"^Riasztás (.+?) szoftverek (.+?) javított sérülékenységeiről$",
         "Alert: vulnerabilities fixed in {0} software ({1})"),
        (r"^Riasztás (.+?) szoftverek (.+?) javított sérülékenységéről$",
         "Alert: vulnerability fixed in {0} software ({1})"),
        (r"^Riasztás (?:az|a) (.+?) sérülékenységeiről$", "Alert: vulnerabilities in {0}"),
        (r"^Riasztás (?:az|a) (.+?) sérülékenységéről$", "Alert: vulnerability in {0}"),
    ],
    "ro": [
        # DNSC mêle alertes, communiqués et revues hebdomadaires ; le filtre de source ne garde
        # que les lignes « ALERTĂ ». Les motifs ci-dessous réordonnent la formule roumaine.
        (r"^ALERTĂ: Vulnerabilitate critică la nivelul unei biblioteci (.+)$",
         "Alert: critical vulnerability in a {0} library"),
        (r"^ALERTĂ: Vulnerabilități critice identificate (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerabilities identified in {0}"),
        (r"^ALERTĂ: Vulnerabilități critice exploatate activ (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerabilities actively exploited in {0}"),
        (r"^ALERTĂ: Vulnerabilitate critică (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerability in {0}"),
        (r"^ALERTĂ: Vulnerabilități critice (?:la nivelul|în) (.+)$",
         "Alert: critical vulnerabilities in {0}"),
        (r"^ALERTĂ: (.+)$", "Alert: {0}"),
    ],
    "sk": [
        # « Kritická zraniteľnosť TCP v jadre Linux » : la table de mots donnerait « in the
        # kernel Linux » ; le motif replace « kernel » du bon côté.
        (r"^Kritická zraniteľnosť (.+) v jadre Linux$",
         "Critical vulnerability {0} in the Linux kernel"),
        (r"^Kritické zraniteľnosti v jadre Linux$",
         "Critical vulnerabilities in the Linux kernel"),
    ],
}


def translate_title(title: str, langue: str = "de") -> str:
    """Traduit les locutions d'un titre d'avis, sans toucher au nom du produit."""
    # Certains flux laissent des espaces doubles (« identificate  la nivelul NGINX ») : les
    # motifs ne les prévoyaient pas, et la ligne retombait en roumain.
    title = re.sub(r"\s+", " ", title.strip())
    for motif, gabarit in _MOTIFS.get(langue, ()):
        trouve = re.match(motif, title.strip())
        if trouve:
            # Certains gabarits utilisent plusieurs groupes (produit + identifiant CVE). On
            # continue ensuite avec la table de mots : un titre réécrit garde parfois un
            # substantif hongrois au milieu (« PHP futtatókörnyezet »).
            title = gabarit.format(*trouve.groups())
            break
    for source, cible in _TERMES.get(langue, ()):
        if source in title:
            title = title.replace(source, cible)
    for mois, anglais in _MOIS.get(langue, {}).items():
        title = re.sub(rf"\b{mois}\b", anglais, title)
    return title


def translate_german(title: str) -> str:
    """Compatibilité : l'allemand restait le seul cas traduit avant l'ouverture aux autres CERT."""
    return translate_title(title, "de")


ALERTS = "Alerts & Vulnerabilities"
DARKWEB = "Dark web & Ransomware"
NEWS = "News & Media"
INTEL = "Threat Intelligence"
BLOGS = "Blogs & OSINT"
AI_AGENTS = "AI Incidents & Agents"
CATEGORY_ORDER = [ALERTS, AI_AGENTS, DARKWEB, NEWS, INTEL, BLOGS]
#: Cadence attendue par categorie, en jours : au-dela, une source est en retard, pas seulement
#: lente. Un CERT publie quand il a un avis, une source d'intelligence environ une fois par
#: mois ; un seuil unique a quinze jours criait « muette » sur les seconds (VirusTotal, 20 jours).
CADENCE_JOURS = {ALERTS: 14, DARKWEB: 14, NEWS: 7, INTEL: 30, BLOGS: SEUIL_SILENCE_BLOG}
CADENCE_PAR_DEFAUT = 14

#: Cadence propre par source, en jours, quand la mesure la donne plus lente que sa categorie.
#: Mesuree sur les intervalles des vingt derniers billets (1,5 x la mediane, arrondi superieur).
#: Seules les sources plus lentes que leur categorie figurent ici : baisser la cadence d'une
#: source rapide ne ferait qu'ajouter des alertes. Mesure du 11 decembre 2026.
CADENCE_SOURCES = {
    # Dormantes depuis des mois (DFIR : 24 aout ; Embrace The Red : 13 octobre), gardees pour
    # leurs archives : une cadence d'un an les sort du bandeau sans les retirer du code.
    "The DFIR Report": 365,
    "Embrace The Red": 365,
    "Apple Security Research": 180,
    "Detectify Labs": 90,
    "HP Wolf Security": 90,
    "Shielder": 90,
    "Volexity": 90,
    "Kevin Beaumont (Medium)": 60,
    "Objective-See": 60,
    "Ivanti Advisories": 45,
    "Jenkins": 45,
    "Embee Research": 45,
    "JPCERT/CC": 30,
    "NCSC-FI": 30,
    "RIA (Estonia)": 30,
    "Ars Technica (Security)": 30,
    "BleepingComputer": 14,
    "CNIL": 14,
    "CSO Online": 14,
    "CyberScoop": 14,
    "Cybersecurity Dive": 14,
    "Dark Reading": 14,
    "Graham Cluley": 14,
    "Help Net Security": 14,
    "IT-Connect": 14,
    "Infosecurity Magazine": 14,
    "Krebs on Security": 14,
    "Le Monde Informatique Sécurité": 14,
    "Security Affairs": 14,
    "Security.nl": 14,
    "SecurityWeek": 14,
    "TechCrunch (Security)": 14,
    "The Hacker News": 14,
    "The Record": 14,
    "The Register": 14,
    "UnderNews": 14,
    "Wired Security": 14,
    "MITRE ATT&CK": 180,
    "VirusTotal Blog": 45,
    "Oracle Security Alerts": 60,
}


def cadence_source(source: dict) -> int:
    """Jours attendus entre deux publications de cette source.

    Trois niveaux : la table par source (`CADENCE_SOURCES`), puis un `cadence_jours` pose sur
    l'entree, puis la cadence de la categorie. MITRE publie deux versions d'ATT&CK par an, la
    signaler a trente jours serait un faux positif permanent.
    """
    nom = source.get("name")
    if nom in CADENCE_SOURCES:
        return CADENCE_SOURCES[nom]
    propre = source.get("cadence_jours")
    if isinstance(propre, int) and propre > 0:
        return propre
    return CADENCE_JOURS.get(source.get("category"), CADENCE_PAR_DEFAUT)


SOURCE_RANSOMWARE_LIVE = "Ransomware.live"
SOURCE_KEV = "CISA KEV"
SOURCE_GITHUB = "GitHub Advisory"
SOURCE_RANSOMWARE_API = "Ransomware.live (victims)"
SOURCE_RANSOMWARE_TAXII = "Ransomware.live (PRO TAXII)"
RANSOMWARE_TAXII_OBJECTS = (
    "https://api-pro.ransomware.live/taxii2/intel/collections/"
    "6d1c4c3e-6a4f-5d6b-9a63-1f0f5c1e7a01/objects/")
MAX_TAXII_PAGES = 20
SOURCE_RANSOMLOOK = "RansomLook"
RANSOMLOOK_POSTS_URL = "https://www.ransomlook.io/api/posts"
SOURCE_RANSOMFEED = "Ransomfeed.it"
RANSOMFEED_URL = "https://api.ransomfeed.it/offset/200"
SOURCE_THREATCLUSTER = "ThreatCluster"
SOURCE_MALWAREBAZAAR = "MalwareBazaar"
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
MALWAREBAZAAR_WINDOW_HOURS = 168
MALWAREBAZAAR_RECENT_HOURS = 24
MALWAREBAZAAR_MASS_MIN_SAMPLES = 50
MAX_MALWAREBAZAAR_RECORDS = 10_000
# AlienVault OTX (LevelBlue) : pulses communautaires en lecture seule. La cle est
# optionnelle et transmise dans l'en-tete X-OTX-API-KEY. Mesure du 23 decembre 2026 :
# 6 pulses modifies sur 24 h pour 36 280 octets avec limit=20; plafond 2 Mo (55 fois
# cette mesure) et une seule page de 20 pulses, sans pagination.
SOURCE_OTX = "AlienVault OTX"
OTX_API = "https://otx.alienvault.com/api/v1/pulses/activity"
OTX_PULSE_URL = "https://otx.alienvault.com/pulse/"
OTX_LIMIT = 20
OTX_MAX_RESPONSE = 2_000_000
# VulDB : flux RSS recent, optionnel et sans cle. Mesure du 23 decembre 2026 : 100 entrees
# sur 1 h 28, 131 846 octets, 33 classes Risk: critical. Le flux etant plafonne a 100
# entrees, chaque passage horaire memorise les nouvelles CVE critiques; le rapport
# quotidien relit cette memoire pour couvrir sa fenetre. 524 288 octets = 4 fois la mesure.
SOURCE_VULDB = "VulDB (CC BY-NC-SA 4.0)"
VULDB_RSS_URL = "https://vuldb.com/rss/recent"
VULDB_LICENSE_URL = "https://creativecommons.org/licenses/by-nc-sa/4.0/"
VULDB_STATE_FILE = "vuldb_seen.json"
VULDB_STATE_VERSION = 1
VULDB_STATE_MAX = 4000
VULDB_RETENTION_HOURS = 72
VULDB_MAX_ITEMS = 100
VULDB_MAX_RESPONSE = 524_288
VULDB_RSS_ENABLED = _env_bool("VULDB_RSS_ENABLED", False)
VULDB_STACK_ONLY = _env_bool("VULDB_STACK_ONLY", True)
# CVE List (cvelistV5) : la source qui manquait le 2 janvier 2027. Une CVE de la CNA bcorg
# (Bouncy Castle) publiee a 08:11 n'etait ni dans GitHub Advisory, ni encore dans NVD, ni dans
# le miroir CIRCL — seule la CVE List l'avait, 4 minutes apres publication. Le canal Telegram
# qui la montrait lit ce depot, et son message en reprend mot pour mot le vecteur et les
# references. Le flux n'est pas cher (mesure du 2 janvier : 104 commits en 27 h, 269 CVE
# nouvelles, ~1 commit toutes les 16 min) mais il est *volumineux* : sans filtre, +269 fiches
# par jour pour environ 500 articles collectes. D'ou le tri a l'entree.
SOURCE_CVE_LIST = "CVE List (cvelistV5)"
CVE_LIST_COMMITS_API = "https://api.github.com/repos/CVEProject/cvelistV5/commits"
CVE_LIST_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/{sha}/{chemin}"
CVE_LIST_STATE_FILE = "cve_list_state.json"
CVE_LIST_STATE_VERSION = 1
CVE_LIST_STATE_MAX = 5000
CVE_LIST_PAGES = _env_int("CVE_LIST_PAGES", 3, 1)
CVE_LIST_COMMITS_MAX = _env_int("CVE_LIST_COMMITS_MAX", 40, 1)
#: Plancher CVSS, en dixiemes (7.0 par defaut) : mesure du 2 janvier 2027, 35 % des CVE
#: publiees sont a 7 ou plus, soit ~94 fiches par jour ; a 6 ce serait 162, a 4 pres de 240.
CVE_LIST_CVSS_MIN = _env_int("CVE_LIST_CVSS_MIN_X10", 70, 0) / 10
CVE_LIST_MAX = _env_int("CVE_LIST_MAX", 60, 1)
#: Surveillance textuelle : le perimetre du projet (Fortinet, CMS, socle), la pile suivie par
#: `detect_stack`, et les produits cites le 2 janvier 2027 dans la demande (« bouncy castle »).
#: Surchargeable par `CVE_LIST_MOTS_CLES` (liste separee par des virgules).
CVE_LIST_MOTS_CLES = tuple(
    mot.strip().lower() for mot in _env_str(
        "CVE_LIST_MOTS_CLES",
        "fortinet,fortios,fortianalyzer,fortiweb,forticlient,fortimanager,"
        "wordpress,woocommerce,drupal,joomla,typo3,magento,prestashop,"
        "openssl,bouncy castle,tomcat,spring,log4j,keycloak,struts,"
        "citrix,ivanti,veeam,exchange server,sharepoint,"
        "gitlab,jenkins,atlassian,confluence,jira,"
        "kubernetes,docker,vmware,proxmox,"
        "box,slack,teams,outlook",
    ).split(",")
    if mot.strip()
)
# Patchstack : la base https://patchstack.com/database n'offre ni flux ni API gratuite
# (mesure du 2 janvier 2027 : `/database/api/v2/latest` -> 401 sans PSKey, `/database/` rendu
# par JavaScript, `/feed/` et `/rss/` sans flux, robots.txt interdit `/api/`). Mais Patchstack
# est une CNA : ses avis portent une CVE, sont repris par GitHub Advisory et citent
# patchstack.com/database dans leurs references. Le collecteur repart donc des pages de l'API
# Advisory — memoisees par `_github_advisories`, donc aucun appel en plus ni quota consomme —
# et ne garde que les avis dont le CNA est confirme Patchstack par l'API CVE.
SOURCE_PATCHSTACK = "Patchstack (CNA)"
PATCHSTACK_LINK = "https://patchstack.com/database/"
PATCHSTACK_MOTIF = "patchstack.com/database"
PATCHSTACK_CNA_API = "https://cveawg.mitre.org/api/cve/"
PATCHSTACK_CACHE_FILE = "patchstack_cache.json"
PATCHSTACK_CACHE_VERSION = 1
PATCHSTACK_CACHE_MAX = 4000
#: Plafond de verifications CNA par passage. Au-dela, l'avis reste a GitHub Advisory : le
#: catalogue ne perd rien, seule l'attribution est differee au passage suivant.
PATCHSTACK_CNA_MAX = _env_int("PATCHSTACK_CNA_MAX", 20, 0)
MAX_PATCHSTACK_ADVISORIES = 20
# FortiGuard IPS : le flux ne dit pas des vulnerabilites mais des signatures. Chaque entree
# est un lot (« Newly Added (3) Fortinet.Fortianalyzer.CVE-2026-147577.Authentication.Bypass
# (Critical) vite.CVE-2026-140097.Remote.Code.Execution (Critical) »). Mesure du 2 janvier
# 2027 : 10 entrees, 54 597 octets, 137 mentions de CVE. Le collecteur ne garde que les
# signatures *ajoutees* (jamais les modifiees), critiques, et les CVE de 2020 ou apres : la
# longue traine descend jusqu'a 2008 et ne dit rien de l'actualite.
SOURCE_IPS = "FortiGuard IPS (signatures)"
IPS_RSS_URL = "https://filestore.fortinet.com/fortiguard/rss/ipsdatabase.xml"
IPS_MAX_RESPONSE = 524_288
IPS_ANNEE_MIN = 2020
IPS_MAX_ARTICLES = 15
_RE_IPS_SIGNATURE = re.compile(
    r"(?P<prefixe>[A-Za-z0-9][A-Za-z0-9_.\-]*?)\."
    r"(?P<cve>CVE-(?P<annee>\d{4})-\d{4,})\."
    r"(?P<type>[A-Za-z0-9_.\-]+)")
_RE_IPS_GRAVITE = re.compile(r"^\((Critical|High|Medium|Low)\)$")
#: Flux a servir en premier quand plusieurs sources couvrent la meme chose : Outbreak Alert
#: est la seule source Fortinet qui dise l'exploitation active, et elle recoupe souvent un
#: avis PSIRT ou une signature IPS. Demande de l'utilisateur, 2 janvier 2027.
SOURCE_FORTIGUARD_OUTBREAK = "FortiGuard Outbreak Alert"
SOURCES_EN_TETE = frozenset({SOURCE_FORTIGUARD_OUTBREAK})
#: Budget global du rapport quotidien RansomLook (64 jours). Mesure publique du 20 decembre
#: 2026 : 3 413 posts, 371 997 octets recus en 9,66 s. 100 000 posts couvrent environ 29 fois
#: ce volume, et 180 s environ 18 fois cette duree : une source hostile ne peut plus faire
#: croitre la liste ou la boucle sans fin explicite.
MAX_RANSOMLOOK_RELEVES = 100_000
MAX_RANSOMLOOK_SECONDES = 180
SOURCE_HIBP = "Have I Been Pwned"
SOURCE_EUVD = "EUVD (ENISA)"
SOURCE_REDHAT = "Red Hat (CVE)"
SOURCE_NVD = "NVD (éditeurs)"
SOURCE_METASPLOIT = "Metasploit (CVE armées)"
SOURCE_SIEMENS = "Siemens ProductCERT"
SIEMENS_CSAF = "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"
# SEC EDGAR, Item 1.05 des formulaires 8-K : la divulgation officielle d'un incident matériel
# de cybersécurité. Le flux `getcurrent` ne sert que les dépôts les plus récents — 100 entrées
# couvrent 1 h 28, mesuré le 1er janvier 2027 — donc un passage quotidien y perdait tout dépôt
# publié en dehors de cette heure. La recherche plein texte d'EDGAR accepte, elle, une plage de
# dates et rend les dépôts qui citent l'item.
SOURCE_EDGAR = "SEC EDGAR 8-K (Item 1.05)"
EDGAR_RECHERCHE = "https://efts.sec.gov/LATEST/search-index"
#: Document principal d'un dépôt : la page qu'un lecteur peut ouvrir.
EDGAR_ARCHIVES = "https://www.sec.gov/Archives/edgar/data/{cik}/{accession}/{fichier}"
EDGAR_LIEN = "https://www.sec.gov/edgar/search/"
#: Fenêtre propre du collecteur : celle du rapport (27 h) manquerait un dépôt du samedi quand
#: le passage du lundi tourne. La déduplication par lien empêche la redite d'un jour sur
#: l'autre, donc une fenêtre large ne coûte que des requêtes, pas des doublons.
EDGAR_DAYS = _env_int("EDGAR_DAYS", 7, 1)
#: Plafond de dépôts retenus par passage : la recherche rend 39 mentions d'`Item 1.05` sur une
#: année entière (mesure du 1er janvier 2027), donc cent laisse une marge très large.
EDGAR_MAX_DEPOTES = 100
#: Plafond de requêtes par passage : la recherche pagine par cent, donc dix pages couvrent
#: mille dépôts. Ce plafond-ci est aussi la garde contre un service qui resservirait la même
#: page : sans lui, `from` avancerait sans que le compte de dépôts change, et la boucle ne
#: s'arrêterait jamais. La SEC plafonne à 10 requêtes/s.
EDGAR_MAX_REQUETES = 10
SOURCE_GCP = "GCP (bulletins)"
SOURCE_ORCA = "Orca AI Incident Archive"
ORCA_REPOSITORY = "https://github.com/Continuum-AI-Corp/Orca-AI-Incident-Archive"
ORCA_API = "https://api.github.com/repos/Continuum-AI-Corp/Orca-AI-Incident-Archive/commits/main"
ORCA_RAW = ("https://raw.githubusercontent.com/Continuum-AI-Corp/"
            "Orca-AI-Incident-Archive/{commit}/dist/incidents.json")
ORCA_LICENSE = "CC BY 4.0"
ORCA_STATE_FILE = "orca_state.json"
ORCA_ALERT_FILE = "orca_alertes.json"
ORCA_ALERT_SEVERITIES = ("critical", "high")
ORCA_MAX_RECORDS = 2000
ORCA_MAX_ARTICLES = 8
ORCA_INITIAL_DAYS = 7
# VulnCheck KEV (community, gratuit) : catalogue plus large que CISA, et publie plus tot.
# Le jeton se prend sur console.vulncheck.com ; sans lui le collecteur ne fait rien.
SOURCE_VULNCHECK = "VulnCheck KEV"
VULNCHECK_URL = "https://api.vulncheck.com/v3/backup/vulncheck-kev"
VULNCHECK_FICHIER = "vulncheck_known_exploited_vulnerabilities.json"
#: Le catalogue complet pese ~24 Mo compresses (101 461 412 octets decompresses, mesure du
#: 13 decembre 2026) et grossit : plafond dedie, plus de deux fois la mesure, comme Elastic.
TAILLE_MAX_VULNCHECK = 64_000_000
#: Plafond de la taille **decompressee** du catalogue : le zip borne ci-dessus peut contenir
#: bien plus que ce qu'il pese, et `getinfo` le dit avant la lecture. Mesure du 13 decembre
#: 2026 : 101 461 412 octets decompresses pour ~24 Mo telecharges (facteur 4,2) ; 48 Mo
#: refusaient donc le vrai catalogue a chaque run. Separe du plafond de telechargement pour
#: que les tests puissent eprouver la garde sans faire echouer le telechargement.
TAILLE_MAX_CATALOGUE = 256_000_000
MAX_VULNCHECK = 20
#: Fenetre propre : les dates du catalogue sont souvent a minuit, et la fenetre du rapport
#: (27 h) manquerait un ajout de la veille au soir. Trois jours, comme CISA KEV en a deux.
VULNCHECK_DAYS = _env_int("VULNCHECK_DAYS", 3, 1)
#: Flux des bulletins de sécurité Google Cloud : securite uniquement, mais a part.
#: Toutes les entrees partagent le meme `<updated>` (la reconstruction du flux), le titre est
#: un identifiant, et la date, la severite et les CVE vivent dans le HTML.
GCP_FEED = "https://docs.cloud.google.com/feeds/google-cloud-security-bulletins.xml"
# Cle facultative de l'API PRO (gratuite). Sans elle, le collecteur utilise l'acces anonyme.
RANSOMWARE_API_KEY = _env_str("RANSOMWARE_API_KEY", "")
# Jeton GitHub pour l'API Advisory : 5 000 requetes/heure au lieu de 60, quota partage entre tous
# les runners. Le workflow le fournit via ${{ github.token }}.
GITHUB_TOKEN = _env_str("GITHUB_TOKEN", "", "GH_TOKEN")

# Sources hors flux RSS, collectees par du code dedie. Cette liste fait foi : le total affiche
# s'en deduit, donc ajouter un collecteur sans mettre le compteur a jour devient impossible.
# Red Hat y manquait : `collect_redhat` tournait a chaque passage, mais le total affiche
# (122 + 7) ignorait cette huitieme source. Le test de completude le verifie desormais.
EXTRA_SOURCE_NAMES = (
    SOURCE_KEV, SOURCE_PATCHSTACK, SOURCE_GITHUB, SOURCE_RANSOMWARE_API, SOURCE_RANSOMWARE_TAXII,
    SOURCE_RANSOMLOOK, SOURCE_RANSOMFEED, SOURCE_HIBP, SOURCE_MALWAREBAZAAR, SOURCE_OTX,
    SOURCE_EUVD, SOURCE_VULDB, SOURCE_REDHAT, SOURCE_NVD,
    SOURCE_METASPLOIT,
    SOURCE_GCP, SOURCE_SIEMENS, SOURCE_VULNCHECK, SOURCE_EDGAR, SOURCE_IPS,
    SOURCE_CVE_LIST,
)
EXTRA_SOURCES = len(EXTRA_SOURCE_NAMES)
REGISTRES_EXPLOITATION = frozenset({SOURCE_KEV, SOURCE_VULNCHECK, SOURCE_EUVD})

#: Familles d'editeur pour la corroboration independante du shadow seulement : deux
#: publications du meme editeur ne sont pas deux sources independantes. Absent = le nom
#: de la source est sa propre famille. Table explicite, verifiee par un test.
FAMILLES_SOURCES = {
    **{nom: "CISA" for nom in ("CISA Advisories", "CISA ICS Advisories", "CISA KEV")},
    **{nom: "CERT-FR" for nom in ("CERT-FR", "CERT-FR SCADA")},
    **{nom: "Microsoft" for nom in ("Microsoft MSRC", "Microsoft Security")},
    **{nom: "Google" for nom in (
        "Google Project Zero", "Google Security Blog",
        "Google Cloud Threat Intelligence", "Chrome Releases", "GCP (bulletins)")},
    **{nom: "Cisco" for nom in ("Cisco PSIRT", "Cisco Talos")},
    **{nom: "Palo Alto Networks" for nom in (
        "Palo Alto Advisories", "Unit 42 (Palo Alto)")},
    **{nom: "Ransomware.live" for nom in (
        "Ransomware.live", "Ransomware.live (PRO TAXII)", "Ransomware.live (victims)")},
    **{nom: "CyberScoop" for nom in ("CyberScoop", "CyberScoop (Ransomware)")},
    **{nom: "Help Net Security" for nom in (
        "Help Net Security", "Help Net Security (Ransomware)")},
    **{nom: "Kaspersky" for nom in ("Kaspersky ICS CERT", "Securelist (Kaspersky)")},
    **{nom: "Fortinet" for nom in ("FortiGuard PSIRT", "FortiGuard Outbreak Alert",
                                   "FortiGuard Threat Signal", "Fortinet Firmware Updates",
                                   "Fortinet Threat Research")},
    SOURCE_IPS: "Fortinet",
}
# Pistes API non câblées ici car elles ne produisent pas des articles RSS :
# CIRCL CVE Search (JSON CVE), Feodo Tracker (IP de C2), GitHub Search (PoC).
# GitHub Advisory, lui, est branché dans collect_github_advisories().

# Une source en erreur n'empêche pas le rapport : elle apparaît dans le bandeau jaune du mail.
RSS_SOURCES = [
    # CERT & autorités. Les titres des CERT non anglophones suivent des formules fixes : la clé
    # « translate » nomme la table de locutions à appliquer (voir _TRADUCTIONS), pour que le flux
    # reste lisible en anglais sans toucher au nom du produit.
    # CERT-FR ne publie qu'un flux utile : le combiné /feed/ contient les mêmes quarante avis que
    # /avis/feed/, et les alertes séparées sont mortes (/alert/feed/ vide, /alerte/feed/ figé en
    # 2024). Déclarer les deux doublait la requête pour un contenu identique.
    {"name": "CERT-FR", "url": "https://cert.cyber.gouv.fr/feed/", "category": ALERTS, "country": "FR", "translate": "fr"},
    # CERT Santé : CERT sectoriel français de la santé. Flux d'avis et non de sensibilisation —
    # chaque entrée porte un produit, un CVE et un correctif — et il comble l'angle « secteur
    # santé » noté plus bas comme absent. Titres « Produit - CVE », donc sans table de traduction.
    # Désactivé temporairement le 18 décembre 2026 : le portail a migré vers esante.gouv.fr
    # et le flux RSS officiel y répond par une page anti-robot Incapsula, pas du XML.
    # Retirer `disabled` quand l'ANS rend le flux de nouveau lisible par le moteur.
    {"name": "CERT Santé (FR)", "url": "https://esante.gouv.fr/rss-alertes-vulnerabilites.xml", "category": ALERTS, "country": "FR", "max": 10, "disabled": True},
    # CERT-FR SCADA : avis ICS du CERT-FR. Flux distinct de /feed/ (un seul lien commun sur
    # dix en soixante jours), il apporte les éditeurs que CISA ICS ne couvre pas toujours
    # (Moxa, Belden, macmon) et suit la même formule française, donc la même table.
    {"name": "CERT-FR SCADA", "url": "https://cert.cyber.gouv.fr/feed/scada/", "category": ALERTS, "country": "FR", "translate": "fr"},
    {"name": "CERT-EU", "url": "https://cert.europa.eu/publications/security-advisories-rss", "category": ALERTS, "country": "EU"},
    {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "category": ALERTS},
    {"name": "NCSC UK", "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "category": ALERTS, "country": "GB"},
    # CSIRT Italia : le flux du CSIRT, hébergé par l'ACN (autorité nationale italienne).
    {"name": "CSIRT Italia", "url": "https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192", "category": ALERTS, "country": "IT", "translate": "it"},
    # CIRCL publie en anglais : aucune traduction à appliquer.
    {"name": "CIRCL (Luxembourg)", "url": "https://www.circl.lu/rss.xml", "category": ALERTS, "country": "LU"},
    # CERT.at : flux « Warnungen », en allemand, même formule que le BSI.
    {"name": "CERT.at", "url": "https://cert.at/cert-at.de.warnings.rss_2.0.xml", "category": ALERTS, "country": "AT", "translate": "de"},
    # NSM : « sårbarhetsvarsler » (alertes de vulnérabilité), en norvégien.
    {"name": "NSM (Norvège)", "url": "https://nsm.no/rss/sarbarhetsvarsler-fra-nsm/", "category": ALERTS, "country": "NO", "translate": "no"},
    # NKI : le flux mêle avis techniques et campagnes de sensibilisation hongroises. « require »
    # ne garde que les titres qui parlent de vulnérabilité (sérülékenység), avant traduction.
    # Adresse déplacée : l'ancienne /figyelmeztetesek/riasztas/ redirige vers /feed/riasztasok/.
    {"name": "NKI (Hongrie)", "url": "https://nki.gov.hu/feed/riasztasok/", "category": ALERTS, "country": "HU", "translate": "hu", "require": "sérülékenység"},
    # NÚKIB (Tchéquie) : observation hors ligne seulement. Le flux mêle alertes, analyses et
    # actualités sans marqueur de catégorie filtrable proprement ; les droits de rediffusion ne
    # sont pas établis (aucune licence dans le flux). On garde l'URL et une fixture pour le
    # jour où ces deux points seront tranchés ; aucune collecte tant que `disabled` est présent.
    {"name": "NÚKIB – Portail (Tchéquie)", "url": "https://portal.nukib.gov.cz/rss.xml", "category": ALERTS, "country": "CZ", "disabled": True, "observation": True},
    # DNSC : alertes « ALERTĂ », communiqués et revues hebdomadaires dans le même flux.
    {"name": "DNSC (Roumanie)", "url": "https://dnsc.ro/feed", "category": ALERTS, "country": "RO", "translate": "ro", "require": "ALERTĂ"},
    # SK-CERT : le flux n'existe que sous cette forme encodée (%3F à la place de « ? »), et
    # ses entrées ne portent aucune date — d'où « sans_date », qui les date à l'arrivée.
    {"name": "SK-CERT (Slovaquie)", "url": "https://www.sk-cert.sk/index.html%3Ffeed=rss", "category": ALERTS, "country": "SK", "translate": "sk", "require": "zraniteľn", "sans_date": True},
    # INCIBE : titres espagnols, mais chaque entrée porte son titre anglais dans la description.
    {"name": "INCIBE-CERT (Espagne)", "url": "https://www.incibe.es/en/incibe-cert/alerta-temprana/avisos/feed", "category": ALERTS, "country": "ES", "english_title": True},
    # NCSC Ireland publie ses avis en anglais, avec les CVE : aucune traduction à appliquer.
    {"name": "NCSC Ireland", "url": "https://www.ncsc.gov.ie/news/alerts.rss", "category": ALERTS, "country": "IE"},
    # NCSC-FI existe en finnois et en anglais : on prend l'anglais, aucun entretien de traduction.
    {"name": "NCSC-FI", "url": "https://www.kyberturvallisuuskeskus.fi/feed/rss/en", "category": ALERTS, "country": "FI"},
    {"name": "JPCERT/CC", "url": "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf", "category": ALERTS},
    {"name": "CERT/CC", "url": "https://kb.cert.org/vuls/atomfeed/", "category": ALERTS},
    # /fr/rss.xml répond encore 200 mais reste figé au 26 août 2025 (six entrées mortes, deux
    # langues mélangées) ; /fr/rss porte les dix dernières actualités. Un 200 ne prouve pas
    # qu'un flux vit : audit_sortie voyait Safeonweb à 470 jours sans nouvel article.
    {"name": "Safeonweb (Belgique)", "url": "https://safeonweb.be/fr/rss", "category": ALERTS, "country": "BE", "translate": "fr"},
    {"name": "CCB Belgique", "url": "https://ccb.belgium.be/advisories.xml", "category": ALERTS, "country": "BE"},
    {"name": "NCSC-NL", "url": "https://advisories.ncsc.nl/rss/advisories", "category": ALERTS, "country": "NL", "translate": "nl"},
    {"name": "CERT Polska", "url": "https://cert.pl/rss.xml", "category": ALERTS, "country": "PL", "translate": "pl"},
    {"name": "BSI CERT-Bund", "url": "https://wid.cert-bund.de/content/public/securityAdvisory/rss", "category": ALERTS, "country": "DE", "translate": "de", "max": 30},
    {"name": "CERT-SE", "url": "https://www.cert.se/feed", "category": ALERTS, "country": "SE", "translate": "sv"},
    {"name": "CERT.hr", "url": "https://www.cert.hr/feed/", "category": ALERTS, "country": "HR", "translate": "hr"},
    {"name": "SI-CERT", "url": "https://www.cert.si/feed/", "category": ALERTS, "country": "SI", "translate": "sl"},
    {"name": "Full Disclosure", "url": "https://seclists.org/rss/fulldisclosure.rss", "category": ALERTS},
    {"name": "SANS ISC Diary", "url": "https://isc.sans.edu/rssfeed.xml", "category": ALERTS},
    # Vulnérabilités / exploits / avis fournisseurs
    # Outbreak Alerts en tete du bloc : c'est la seule source Fortinet qui dise l'exploitation
    # active, une entree par campagne (NemesIIS, React2Shell, Microsoft IIS…) et non par
    # signature. Cadence longue : la vingtaine d'entrees couvre environ quatre mois.
    {"name": SOURCE_FORTIGUARD_OUTBREAK,
     "url": "https://filestore.fortinet.com/fortiguard/rss/outbreakalert.xml",
     "category": ALERTS, "cadence_jours": 30},
    {"name": "FortiGuard PSIRT", "url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml", "category": ALERTS},
    {"name": "Microsoft MSRC", "url": "https://api.msrc.microsoft.com/update-guide/rss", "category": ALERTS, "max": 10},
    {"name": "Palo Alto Advisories", "url": "https://security.paloaltonetworks.com/rss.xml", "category": ALERTS},
    {"name": "Cisco PSIRT", "url": "https://sec.cloudapps.cisco.com/security/center/psirtrss20/CiscoSecurityAdvisory.xml", "category": ALERTS},
    {"name": "CIS Advisories", "url": "https://www.cisecurity.org/feed/advisories", "category": ALERTS},
    # Deux avis retenus du depot dnlongen/Infosec-News (11 decembre 2026).
    {"name": "Splunk Security Announcements",
     "url": "https://advisory.splunk.com/feed.xml", "category": ALERTS},
    {"name": "Oracle Security Alerts",
     "url": "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml",
     "category": ALERTS},
    # Cinq avis et alertes retenus du depot phretor/infosec-opml (11 decembre 2026).
    {"name": "Canadian Centre for Cyber Security",
     "url": "https://www.cyber.gc.ca/api/cccs/atom/v1/get?feed=alerts_advisories&lang=en",
     "category": ALERTS},
    {"name": "NHS Digital Cyber Alerts",
     "url": "https://digital.nhs.uk/feed/cyber-alerts-feed.xml", "category": ALERTS},
    {"name": "Linux kernel CVE announcements",
     "url": "https://lore.kernel.org/linux-cve-announce/new.atom", "category": ALERTS},
    {"name": "Kaspersky ICS CERT", "url": "https://ics-cert.kaspersky.com/feed/", "category": ALERTS},
    {"name": "RIA (Estonia)", "url": "https://www.ria.ee/en/rss-feeds/rss.xml", "category": ALERTS,
     "country": "EE"},
    # Ivanti : un bulletin mensuel qui recense les correctifs par produit, sans CVE dans le
    # résumé du flux. Le titre est générique, le détail est dans la page liée. Il n'entre dans
    # le mode alerte que si « Ivanti » est dans le périmètre de l'utilisateur (nom de source).
    {"name": "Ivanti Advisories", "url": "https://www.ivanti.com/blog/topics/security-advisory/rss", "category": ALERTS},
    # Ubuntu publie des avis numerotes USN, en anglais, avec la version corrigee.
    {"name": "Ubuntu (USN)", "url": "https://ubuntu.com/security/notices/rss.xml", "category": ALERTS},
    {"name": "oss-security", "url": "https://seclists.org/rss/oss-sec.rss", "category": ALERTS, "filter": True},
    {"name": "Chrome Releases", "url": "https://feeds.feedburner.com/GoogleChromeReleases", "category": ALERTS, "filter": True, "max": 5},
    {"name": "GitLab", "url": "https://docs.gitlab.com/releases/patch-releases.xml", "category": ALERTS},
    {"name": "Jenkins", "url": "https://www.jenkins.io/security/advisories/rss.xml", "category": ALERTS},
    # Agregateur d'exploits : prend le relais d'Exploit-DB, dont le flux ne bouge plus qu'une fois par quinzaine.
    {"name": "Sploitus", "url": "https://sploitus.com/rss", "category": ALERTS, "age_cap": True},
    # OT / ICS : seul canal couvrant les automates, que les CERT generalistes ne traitent pas.
    {"name": "CISA ICS Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/ics-advisories.xml", "category": ALERTS},
    # Plafond releve de 5 a 25 le 2 janvier 2027 : le flux en publie 25 et la lecture est deja
    # payee. A 5, CVE-2026-163818 (TRENDnet, CVSS v3 7.3) tombait sous la coupe alors que ses
    # voisines passaient — c'est notre seul relais des CVE de la CNA VulDB.
    {"name": "CVEfeed", "url": "https://cvefeed.io/rssfeed/latest.xml", "category": ALERTS,
     "max": 25},
    {"name": "Zero Day Initiative", "url": "https://www.zerodayinitiative.com/rss/published/", "category": ALERTS},
    {"name": "Exploit-DB", "url": "https://www.exploit-db.com/rss.xml", "category": ALERTS},
    # Dark web / ransomware
    {"name": SOURCE_RANSOMWARE_LIVE, "url": "https://ransomware.live/cyberattacks.xml", "multilingue": True, "category": DARKWEB},
    # ThreatCluster publie les revendications des groupes d'extorsion en RSS public sans cle.
    # Poids volontairement faible : allegation a recouper, pas une victime confirmee.
    {"name": SOURCE_THREATCLUSTER, "url": "https://threatcluster.io/dark-web/feed.xml", "category": DARKWEB,
     "unverified_claim": True},
    # RansomLook (CC BY 4.0) n'est plus un flux RSS : collect_ransomlook lit son API JSON.
    # Flux thématisés : ils sont collectés avant les flux généralistes des mêmes sites, donc
    # l'article ransomware est rattaché à cette rubrique et le doublon est écarté plus loin.
    {"name": "Help Net Security (Ransomware)", "url": "https://www.helpnetsecurity.com/tag/ransomware/feed/", "category": DARKWEB},
    {"name": "CyberScoop (Ransomware)", "url": "https://cyberscoop.com/tag/ransomware/feed/", "category": DARKWEB},
    # Le flux principal est parfois derriere un challenge Cloudflare depuis le 22/12/2026.
    # Le blog officiel du meme editeur, sur le meme domaine, sert de repli verifie le 22/12.
    {"name": "FrenchBreaches", "url": "https://frenchbreaches.com/feed.xml", "category": DARKWEB, "country": "FR",
     "url_secours": "https://frenchbreaches.com/blog/feed.xml"},
    {"name": "Databreaches.net", "url": "https://databreaches.net/feed/", "category": DARKWEB},
    # Autorite francaise : sanctions RGPD et suites des fuites de donnees.
    {"name": "CNIL", "url": "https://www.cnil.fr/fr/rss.xml", "category": NEWS, "country": "FR",
     # Un regulateur publie des sanctions et des guides : seules les premieres nous parlent.
     "require_any": ["sanction", "amende", "mise en demeure", "violation", "fuite",
                      "piratage", "atteinte", "plainte", "condamne"]},
    # Ventes de bases revendiquees, souvent publiees avant toute confirmation : poids modere.
    {"name": "Dark Web Informer", "url": "https://darkwebinformer.com/rss/", "category": DARKWEB},
    # Actualités & médias
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "category": NEWS},
    {"name": "Cybersecurity Dive", "url": "https://www.cybersecuritydive.com/feeds/news/", "category": NEWS},
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "category": NEWS},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "category": NEWS},
    {"name": "The Record", "url": "https://therecord.media/feed", "category": NEWS},
    {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "category": NEWS},
    # Dark Reading ne publie plus de flux par rubrique (tous en 404) : le flux global est filtre
    # sur les mots-cles pour ecarter les sujets carriere/gouvernance, comme le faisait la rubrique.
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "category": NEWS, "filter": True},
    {"name": "Help Net Security", "url": "https://www.helpnetsecurity.com/feed/", "category": NEWS},
    {"name": "CyberScoop", "url": "https://cyberscoop.com/feed/", "category": NEWS},
    {"name": "Security Affairs", "url": "https://securityaffairs.com/feed", "category": NEWS},
    {"name": "Wired Security", "url": "https://www.wired.com/feed/category/security/latest/rss", "category": NEWS},
    {"name": "CSO Online", "url": "https://www.csoonline.com/feed/", "category": NEWS},
    {"name": "UnderNews", "url": "https://www.undernews.fr/feed", "category": NEWS},
    {"name": "Le Monde Informatique Sécurité", "url": "https://www.lemondeinformatique.fr/flux/cybersecurite-conformite.xml", "category": NEWS},
    {"name": "IT-Connect", "url": "https://www.it-connect.fr/feed/", "category": NEWS, "filter": True},
            {"name": "Ars Technica (Security)", "url": "https://arstechnica.com/tag/security/feed/", "category": NEWS, "filter": True},
        {"name": "TechCrunch (Security)", "url": "https://techcrunch.com/tag/cybersecurity/feed/", "category": NEWS, "filter": True, "max": 5},
    {"name": "Graham Cluley", "url": "https://www.grahamcluley.com/feed/", "category": NEWS},
    {"name": "Security.nl", "url": "https://www.security.nl/rss/headlines.xml", "category": NEWS, "country": "NL"},
    {"name": "The Register", "url": "https://api.theregister.com/api/v1/article?orderBy=published&site_id=2&remapper=rss&content=node", "category": NEWS},
    {"name": "Infosecurity Magazine", "url": "https://www.infosecurity-magazine.com/rss/news/", "category": NEWS},
    # Threat intelligence / recherche
    {"name": "Google Project Zero", "url": "https://projectzero.google/feed.xml", "category": INTEL},
    # VulnCheck : recherche offensive (exploitation, chasse aux IOC, analyse produit). Le flux
    # porte aussi des billets corporate ; ils restent rares, et `filter` ne les écarterait pas
    # (le nom de l'éditeur contient « vuln »).
    {"name": "VulnCheck", "url": "https://www.vulncheck.com/feed/blog/atom.xml", "category": INTEL},
    {"name": "Google Security Blog", "url": "https://blog.google/innovation-and-ai/technology/safety-security/rss/", "category": INTEL},
    {"name": "OpenAI News", "url": "https://openai.com/news/rss.xml", "category": INTEL, "filter": True, "max": 20},
    {"name": "VirusTotal Blog", "url": "https://blog.virustotal.com/feeds/posts/default", "category": INTEL},
    # Mandiant a rejoint Google Cloud : mandiant.com redirige, le flux vit chez FeedBurner.
    {"name": "Mandiant (GTIG)", "url": "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v", "category": INTEL},
    {"name": "Kubernetes Blog", "url": "https://kubernetes.io/feed.xml", "category": INTEL},
    {"name": "Malwarebytes Labs", "url": "https://www.malwarebytes.com/blog/feed/index.xml", "category": INTEL},
    # Cloud, supply chain et réseau : trois angles que les éditeurs de sécurité ne couvrent pas.
    {"name": "AWS Security Blog", "url": "https://aws.amazon.com/blogs/security/feed/", "category": INTEL},
    # Secteur santé et plateforme macOS : deux angles absents, tous deux anglophones.
    {"name": "HIPAA Journal", "url": "https://www.hipaajournal.com/feed/", "category": INTEL},
    {"name": "Objective-See", "url": "https://objective-see.org/rss.xml", "category": INTEL},
    {"name": "Snyk", "url": "https://snyk.io/blog/feed/", "category": INTEL},
    {"name": "Cloudflare Blog", "url": "https://blog.cloudflare.com/rss/", "category": INTEL},
    {"name": "Bitdefender Labs", "url": "https://www.bitdefender.com/nuxt/api/en-us/rss/labs/", "category": INTEL},
    {"name": "Qualys", "url": "https://blog.qualys.com/feed", "category": INTEL},
    {"name": "Unit 42 (Palo Alto)", "url": "https://unit42.paloaltonetworks.com/feed/", "category": INTEL},
    {"name": "Securelist (Kaspersky)", "url": "https://securelist.com/feed/", "category": INTEL},
    {"name": "Sekoia", "url": "https://www.sekoia.com/blog/rss.xml", "category": INTEL},
    {"name": "Check Point Research", "url": "https://research.checkpoint.com/feed/", "category": INTEL},
    {"name": "Rapid7", "url": "https://www.rapid7.com/rss.xml", "category": INTEL},
    {"name": "Proofpoint", "url": "https://www.proofpoint.com/us/threat-insight-blog.xml", "category": INTEL},
    {"name": "Group-IB", "url": "https://www.group-ib.com/feed/blogfeed/", "category": INTEL},
    # Deux éditeurs absents de la liste : X-Force (IBM) et AhnLab/ASEC. Le flux IBM est le
    # sous-flux « Threat Intelligence » de security.com (/221), celui que la page déclare ;
    # /rss/v1/blogs/rss.xml sans suffixe couvre tout le blog, publicité comprise.
    {"name": "IBM Security", "url": "https://www.security.com/rss/v1/blogs/rss.xml/221", "category": INTEL},
    {"name": "ASEC (AhnLab)", "url": "https://asec.ahnlab.com/en/feed/", "category": INTEL},
    {"name": "Wiz", "url": "https://www.wiz.io/feed/rss.xml", "category": INTEL},
    {"name": "ReversingLabs", "url": "https://www.reversinglabs.com/blog/rss.xml", "category": INTEL},
    {"name": "watchTowr Labs", "url": "https://labs.watchtowr.com/rss/", "category": INTEL},
    {"name": "Cisco Talos", "url": "https://blog.talosintelligence.com/rss/", "category": INTEL},
    {"name": "Microsoft Security", "url": "https://www.microsoft.com/en-us/security/blog/feed/", "category": INTEL},
    {"name": "The DFIR Report", "url": "https://thedfirreport.com/feed/", "category": INTEL},
    {"name": "SentinelOne Labs", "url": "https://www.sentinelone.com/labs/feed/", "category": INTEL},
    {"name": "Elastic Security Labs", "url": "https://www.elastic.co/security-labs/rss/feed.xml",
     "category": INTEL, "taille_max": 12_000_000},
    {"name": "Recorded Future", "url": "https://www.recordedfuture.com/feed/", "category": INTEL},
    {"name": "Zscaler ThreatLabz (Red Canary)",
     "url": "https://www.zscaler.com/blogs/feeds/security-research", "category": INTEL},
    # Onze sources retenues apres examen du depot iNadeemDev/cyber-threat-intel-rss-feeds
    # (11 decembre 2026) : vivantes, dates presentes, recherche propre. Les agregateurs
    # (Cyber Security News, GBHackers) sont ecartes : ils recontrent les editeurs deja suivis.
    {"name": "Symantec (Broadcom)", "url": "https://sed-cms.broadcom.com/rss/v1/blogs/rss.xml", "category": INTEL},
    {"name": "HP Wolf Security", "url": "https://threatresearch.ext.hp.com/feed/", "category": INTEL},
    {"name": "Moonlock", "url": "https://moonlock.com/feed", "category": INTEL},
    {"name": "Silent Push", "url": "https://www.silentpush.com/feed/", "category": INTEL},
    {"name": "Cyble", "url": "https://cyble.com/feed/", "category": INTEL},
    {"name": "SOCRadar", "url": "https://socradar.io/feed/", "category": INTEL},
    {"name": "ThreatMon", "url": "https://threatmon.io/feed/", "category": INTEL},
    {"name": "Cofense", "url": "https://cofense.com/feed", "category": INTEL},
    {"name": "Forescout", "url": "https://www.forescout.com/feed/", "category": INTEL},
    {"name": "Darktrace", "url": "https://www.darktrace.com/blog/rss.xml", "category": INTEL},
    {"name": "Morphisec", "url": "https://www.morphisec.com/feed/?post_type=blog", "category": INTEL},
    # Huit sources retenues apres examen du depot zer0yu/CyberSecurityRSS (11 decembre 2026) :
    # recherche propre, en anglais, dates presentes. Les flux chinois et les agregateurs du
    # depot sont ecartes (voir SOURCES.md).
    {"name": "Trail of Bits", "url": "https://blog.trailofbits.com/index.xml", "category": INTEL},
    {"name": "Quarkslab", "url": "https://blog.quarkslab.com/feeds/all.rss.xml", "category": INTEL},
    {"name": "Telekom Security", "url": "https://github.security.telekom.com/atom.xml", "category": INTEL},
    {"name": "Praetorian", "url": "https://www.praetorian.com/blog/feed", "category": INTEL},
    {"name": "Fuzzing Labs", "url": "https://webassembly-security.com/feed/", "category": INTEL},
    {"name": "InfoStealers", "url": "https://www.infostealers.com/learn-info-stealers/feed", "category": INTEL},
    {"name": "Kevin Beaumont (Medium)", "url": "https://medium.com/feed/@networksecurity", "category": INTEL},
    {"name": "Binary Ninja", "url": "https://binary.ninja/feed.xml", "category": INTEL},
    # Trois sources retenues du depot thehappydinoa/awesome-threat-intel-rss (11 decembre 2026).
    {"name": "SOC Prime", "url": "https://socprime.com/blog/feed/", "category": INTEL},
    {"name": "0patch Blog", "url": "https://0patch.com/rss.xml", "category": INTEL},
    # Dix-sept sources retenues du depot phretor/infosec-opml (11 decembre 2026).
    {"name": "Flashpoint", "url": "https://flashpoint.io/blog/feed/", "category": INTEL},
    {"name": "F5 Labs", "url": "https://www.f5.com/labs/rss-feeds/all.xml", "category": INTEL},
    {"name": "SpecterOps", "url": "https://specterops.io/feed/", "category": INTEL},
    {"name": "Datadog Security Labs", "url": "https://securitylabs.datadoghq.com/rss/feed.xml", "category": INTEL},
    {"name": "WithSecure", "url": "https://www.withsecure.com/feed/", "category": INTEL},
    {"name": "LevelBlue SpiderLabs", "url": "https://www.levelblue.com/blogs/spiderlabs-blog/rss.xml", "category": INTEL},
    {"name": "Nextron Systems", "url": "https://www.nextron-systems.com/feed/", "category": INTEL},
    {"name": "Adversa AI", "url": "https://adversa.ai/rss.xml", "category": INTEL},
    {"name": "Apple Security Research", "url": "https://security.apple.com/blog/feed.rss", "category": INTEL},
    {"name": "OpenSSF", "url": "https://openssf.org/feed/", "category": INTEL},
    {"name": "Shielder", "url": "https://www.shielder.com/blog/index.xml", "category": INTEL},
    {"name": "SecureLayer7", "url": "https://blog.securelayer7.net/feed/", "category": INTEL},
    {"name": "Uptycs", "url": "https://www.uptycs.com/blog/rss.xml", "category": INTEL},
    {"name": "runZero", "url": "https://www.runzero.com/blog/index.xml", "category": INTEL},
    {"name": "Embee Research", "url": "https://www.embeeresearch.io/rss/", "category": INTEL},
    {"name": "Resecurity", "url": "https://www.resecurity.com/feed", "category": INTEL},
    {"name": "Criminal IP", "url": "https://blog.criminalip.io/feed/", "category": INTEL},
    # Quatre sources retenues du depot cudeso/OPML-Security-Feeds (11 decembre 2026).
    {"name": "Stormshield", "url": "https://www.stormshield.com/feed/", "category": INTEL},
    {"name": "Detectify Labs", "url": "https://detectify.com/blog/category/labs/feed", "category": INTEL},
    {"name": "AttackIQ", "url": "https://attackiq.com/blog/feed/", "category": INTEL},
    # ATT&CK sort deux versions par an (avril et octobre) : cadence propre de 180 jours.
    {"name": "MITRE ATT&CK", "url": "https://medium.com/feed/mitre-attack", "category": INTEL},
    # Quatre sources retenues du depot ransomfeed/cyber-news (11 decembre 2026).
    {"name": "TrustedSec", "url": "https://www.trustedsec.com/feed.rss", "category": INTEL},
    {"name": "Bishop Fox", "url": "https://bishopfox.com/feeds/blog.rss", "category": INTEL},
    {"name": "Compass Security", "url": "https://blog.compass-security.com/feed/", "category": INTEL},
    {"name": "Embrace The Red", "url": "https://embracethered.com/blog/index.xml", "category": INTEL},
    # Cinq sources retenues du depot dnlongen/Infosec-News (11 decembre 2026).
    {"name": "Huntress", "url": "https://www.huntress.com/blog/rss.xml", "category": INTEL},
    {"name": "FortiGuard Threat Signal",
     "url": "https://filestore.fortinet.com/fortiguard/rss/threatsignal.xml",
     "category": INTEL, "cadence_jours": 7},
    {"name": "Fortinet Firmware Updates",
     "url": "https://support.fortinet.com/rss/firmware.xml",
     "category": INTEL, "max": 5, "cadence_jours": 15},
    {"name": "Fortinet Threat Research",
     "url": "https://feeds.fortinet.com/fortinet/blog/threat-research", "category": INTEL},
    {"name": "Didier Stevens", "url": "https://blog.didierstevens.com/feed/", "category": INTEL},
    {"name": "Windows Incident Response",
     "url": "https://windowsir.blogspot.com/feeds/posts/default", "category": INTEL},
    {"name": "Cyber Threat Alliance",
     "url": "https://www.cyberthreatalliance.org/feed/", "category": INTEL},
    # Huit sources retenues du depot inneromost/CybeRSS (11 decembre 2026).
    {"name": "NetSPI", "url": "https://www.netspi.com/feed/", "category": INTEL},
    {"name": "FourCore", "url": "https://feeds.feedburner.com/fourcore/84qwrnfiny4", "category": INTEL},
    {"name": "Lenny Zeltser", "url": "https://zeltser.com/rss.xml", "category": INTEL},
    {"name": "JerryGamblin", "url": "https://jerrygamblin.com/feed/", "category": INTEL},
    {"name": "ITRES Labs", "url": "https://labs.itresit.es/feed/", "category": INTEL},
    {"name": "it4sec", "url": "https://it4sec.substack.com/feed", "category": INTEL},
    {"name": "cocomelonc", "url": "https://cocomelonc.github.io/feed.xml", "category": INTEL},
    {"name": "CVE Program Blog", "url": "https://medium.com/feed/@cve_program", "category": INTEL},
    {"name": "GreyNoise", "url": "https://www.greynoise.io/blog/rss.xml", "category": INTEL},
    {"name": "Citizen Lab", "url": "https://citizenlab.ca/feed/", "category": INTEL},
    {"name": "Google Cloud Threat Intelligence", "url": "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", "category": INTEL},
    {"name": "CrowdStrike", "url": "https://www.crowdstrike.com/en-us/blog/feed", "category": INTEL},
    {"name": "Volexity", "url": "https://www.volexity.com/feed/", "category": INTEL},
    {"name": "NVISO Labs", "url": "https://blog.nviso.eu/feed/", "category": INTEL, "country": "BE"},
    {"name": "PortSwigger Research", "url": "https://portswigger.net/research/rss", "category": INTEL},
    {"name": "Hackmageddon", "url": "https://www.hackmageddon.com/feed/", "category": INTEL},
    # Blogs & OSINT
        # Reactive le 23/12/2026 apres verification : le flux RSS officiel repond HTTP 200,
        # application/rss+xml, XML valide, avec et sans l'agent navigateur, sans challenge
        # Cloudflare (Cf-Mitigated absent). Le dernier article datait du 22/12/2026 00:07 UTC.
        {"name": "Zataz", "url": "https://www.zataz.com/feed/", "category": BLOGS},
            {"name": "Bellingcat", "url": "https://www.bellingcat.com/feed/", "category": BLOGS},
    {"name": "Risky Business", "url": "https://risky.biz/feeds/risky-business/", "category": BLOGS},
    {"name": "Troy Hunt", "url": "https://www.troyhunt.com/rss/", "category": BLOGS},
    {"name": "Schneier on Security", "url": "https://www.schneier.com/feed/atom/", "category": BLOGS},
    {"name": "DoublePulsar", "url": "https://doublepulsar.com/feed", "category": BLOGS},
    {"name": "Pen Test Partners", "url": "https://www.pentestpartners.com/feed/", "category": BLOGS},
    # infosec.exchange ne publie plus de flux par hashtag ; mastodon.social, si.
    {"name": "Mastodon (infosec)", "url": "https://mastodon.social/tags/infosec.rss", "category": BLOGS, "filter": True, "strong": True, "max": 8},
]

# Le mode alerte parcourait tous les flux : 43 Mo par passage, dont deux tiers pour trois
# hôtes (elastic.co, MSRC, feedburner). L'alerte regarde les CERT nationaux (tout flux
# portant un pays), trois organismes sans pays et, depuis le 29 décembre 2026, quelques
# sources officielles pour leurs seules divulgations d'incident. Les autres blogs restent
# dehors : ils ne portent pas d'avis.
ALERT_EXTRA = ("CISA Advisories", "JPCERT/CC", "CERT/CC")
ALERT_SOURCES = tuple(source for source in RSS_SOURCES
                      if not source.get("disabled")
                      and (source.get("country") or source["name"] in ALERT_EXTRA))

#: Blogs ou flux de securite officiels d'editeurs : en mode alerte, seules leurs
#: divulgations d'incident confirmees sont retenues (pas les conseils ni les produits).
OFFICIAL_INCIDENT_SOURCES = frozenset({
    "Google Security Blog", "Microsoft Security", "AWS Security Blog",
    "Apple Security Research", "OpenAI News", "SEC EDGAR 8-K (Item 1.05)",
})


def sources_alerte() -> tuple[dict, ...]:
    """Flux du mode alerte : les CERT, plus les PSIRT des éditeurs présents dans la stack.

    La liste restreinte aux CERT ramenait le passage de 43 à 11 Mo, mais elle perdait aussi
    les avis Cisco PSIRT et Microsoft MSRC. Mesuré sur un rapport réel : **aucun** des
    articles citant la stack de l'utilisateur ne venait d'une source d'alerte. Les flux dont
    le nom contient un mot de la stack rentrent donc dans l'alerte. Les blogs restent
    dehors, sauf les sources officielles dont seules les divulgations d'incident sont
    gardées en mode alerte.
    """
    selection = list(ALERT_SOURCES)
    vus = {source["name"] for source in selection}
    mots: set[str] = set()
    for variantes in STACK_PRODUCTS.values():
        for variante in variantes:
            texte = str(variante).strip().lower()
            if len(texte) > 2:
                mots.add(texte)
                mots.add(texte.split()[0])
    for source in RSS_SOURCES:
        # Seuls les avis comptent : un blog Cisco Talos ou Microsoft Security parle de la
        # stack sans publier de correctif, et n'a rien à faire dans une alerte.
        if source.get("disabled") or source["name"] in vus or source.get("category") != ALERTS:
            continue
        nom = source["name"].lower()
        if any(mot in nom for mot in mots if len(mot) > 2):
            selection.append(source)
            vus.add(source["name"])
    for source in RSS_SOURCES:
        if (not source.get("disabled") and source["name"] in OFFICIAL_INCIDENT_SOURCES
                and source["name"] not in vus):
            selection.append(source)
            vus.add(source["name"])
    return tuple(selection)

# Lien affiché derrière le nom d'une source : la racine de son site, jamais son flux RSS — ouvrir
# du XML n'aurait aucun intérêt à l'écran.
_SITE_ALIASES = {"wid.cert-bund.de": "https://www.bsi.bund.de/"}


def _site_root(url: str) -> str:
    host = urlsplit(url).netloc
    if host in _SITE_ALIASES:
        return _SITE_ALIASES[host]
    return f"https://{host}/" if host else url


SOURCE_LINKS: dict[str, str] = {s["name"]: _site_root(s["url"]) for s in RSS_SOURCES}
SOURCE_LINKS[SOURCE_KEV] = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
SOURCE_LINKS[SOURCE_GITHUB] = "https://github.com/advisories"
SOURCE_LINKS[SOURCE_PATCHSTACK] = PATCHSTACK_LINK
SOURCE_LINKS[SOURCE_CVE_LIST] = "https://www.cve.org/CVERecord?id="
SOURCE_LINKS[SOURCE_RANSOMWARE_API] = "https://www.ransomware.live/"
SOURCE_LINKS[SOURCE_RANSOMWARE_TAXII] = "https://www.ransomware.live/"
SOURCE_LINKS[SOURCE_RANSOMLOOK] = "https://www.ransomlook.io/"
SOURCE_LINKS[SOURCE_RANSOMFEED] = "https://ransomfeed.it/"
SOURCE_LINKS[SOURCE_THREATCLUSTER] = "https://threatcluster.io/"
SOURCE_LINKS[SOURCE_MALWAREBAZAAR] = "https://bazaar.abuse.ch/"
SOURCE_LINKS[SOURCE_OTX] = "https://otx.alienvault.com/"
SOURCE_LINKS[SOURCE_VULDB] = "https://vuldb.com/"
SOURCE_LINKS[SOURCE_IPS] = "https://www.fortiguard.com/encyclopedia/ips"
SOURCE_LINKS[SOURCE_HIBP] = "https://haveibeenpwned.com/"
SOURCE_LINKS[SOURCE_EUVD] = "https://euvd.enisa.europa.eu/"
SOURCE_LINKS[SOURCE_REDHAT] = "https://access.redhat.com/security/"
SOURCE_LINKS[SOURCE_NVD] = "https://nvd.nist.gov/"
SOURCE_LINKS[SOURCE_METASPLOIT] = "https://www.metasploit.com/"
SOURCE_LINKS[SOURCE_GCP] = "https://docs.cloud.google.com/support/bulletins"
SOURCE_LINKS[SOURCE_SIEMENS] = "https://cert-portal.siemens.com/productcert/"
SOURCE_LINKS[SOURCE_EDGAR] = EDGAR_LIEN
SOURCE_LINKS[SOURCE_VULNCHECK] = "https://www.vulncheck.com/kev"
# Quatre sources vivent chez feedburner : le lien affiche doit mener a leur site, pas a celui
# de The Hacker News (« feeds.feedburner.com » ne dit pas qui publie).
SOURCE_LINKS["The Hacker News"] = "https://thehackernews.com/"
SOURCE_LINKS["Chrome Releases"] = "https://chromereleases.googleblog.com/"
SOURCE_LINKS["Mandiant (GTIG)"] = "https://www.mandiant.com/"
SOURCE_LINKS["FourCore"] = "https://fourcore.io/"

# Pondération des sources (idée reprise de CyberWatch) : 3 = autorité, 2 = recherche,
# 1 = actualité, 0 = blog/OSINT. Le score final est ajusté dans collect_rss.
SOURCE_WEIGHTS = {
    "CERT-FR": 3, "CERT-FR SCADA": 3, "CERT-EU": 3, "CISA Advisories": 3,
    "NCSC UK": 3, "JPCERT/CC": 3, "CCB Belgique": 3,
    "CERT/CC": 3,
    "CSIRT Italia": 3, "CIRCL (Luxembourg)": 3, "CERT.at": 3,
    "NSM (Norvège)": 3, "NCSC-FI": 3,
    "CERT Santé (FR)": 3, "NKI (Hongrie)": 3, "NÚKIB – Portail (Tchéquie)": 3,
    "DNSC (Roumanie)": 3,
    "SK-CERT (Slovaquie)": 3, "INCIBE-CERT (Espagne)": 3, "NCSC Ireland": 3,
    "NCSC-NL": 3, "CERT Polska": 3,
    "BSI CERT-Bund": 3, "CERT-SE": 3, "CERT.hr": 3, "SI-CERT": 3, "Full Disclosure": 2,
    "Safeonweb (Belgique)": 2, "SANS ISC Diary": 2,
    "FortiGuard PSIRT": 3, "FortiGuard Outbreak Alert": 3,
    "FortiGuard Threat Signal": 2, "Fortinet Firmware Updates": 1,
    "Microsoft MSRC": 3, "Palo Alto Advisories": 3,
    "Cisco PSIRT": 3, "Ivanti Advisories": 3, "oss-security": 2, "Chrome Releases": 2,
    "GitLab": 3, "Jenkins": 3, "Sploitus": 2,
    "Ubuntu (USN)": 3, "Red Hat (CVE)": 3,
    "CVEfeed": 2, "Zero Day Initiative": 3, "Exploit-DB": 2,
    "Ransomware.live": 1, "Help Net Security (Ransomware)": 1,
    "Ransomware.live (victims)": 2,
    "Ransomware.live (PRO TAXII)": 2,
    "Have I Been Pwned": 2, "EUVD (ENISA)": 3,
    "NVD (éditeurs)": 3,
    "Metasploit (CVE armées)": 3,
    "GCP (bulletins)": 3,
    "RansomLook": 2,
    "CyberScoop (Ransomware)": 2, "FrenchBreaches": 2,
    "Databreaches.net": 2, "CNIL": 1, "Dark Web Informer": 2,
    "GitHub Advisory": 3, "Patchstack (CNA)": 3, "CISA KEV": 3,
    # Source de reference et de decouverte, pas un avis d'editeur : poids modere.
    "CVE List (cvelistV5)": 2,
    "BleepingComputer": 1, "The Hacker News": 1, "Krebs on Security": 2,
    "Cybersecurity Dive": 2,
    "The Record": 2, "SecurityWeek": 1, "Dark Reading": 2, "Help Net Security": 1,
    "CyberScoop": 2, "Security Affairs": 1, "Wired Security": 1,
    "CSO Online": 1, "UnderNews": 1,
    "Le Monde Informatique Sécurité": 1, "IT-Connect": 1, 
    "Ars Technica (Security)": 1, "TechCrunch (Security)": 1,
    "Graham Cluley": 2, "Security.nl": 1, "The Register": 2,
    "Infosecurity Magazine": 1,
    "Google Project Zero": 3, "VulnCheck": 2, "Unit 42 (Palo Alto)": 3, "Securelist (Kaspersky)": 2,
    "Google Security Blog": 2, "OpenAI News": 2, "VirusTotal Blog": 2,
    "SEC EDGAR 8-K (Item 1.05)": 3,
    "Bitdefender Labs": 2, "Qualys": 2,
    "Mandiant (GTIG)": 3,
    "CISA ICS Advisories": 3, "Kubernetes Blog": 2, "Malwarebytes Labs": 2,
    "AWS Security Blog": 2, "Snyk": 2, "Cloudflare Blog": 2,
    "HIPAA Journal": 2, "Objective-See": 2,
    "Cisco Talos": 3, "Microsoft Security": 2,
    "The DFIR Report": 3, "SentinelOne Labs": 2,
    "Check Point Research": 3, "Rapid7": 2, "Proofpoint": 3,
    "Group-IB": 3, "IBM Security": 3, "ASEC (AhnLab)": 2,
    "Wiz": 2, "ReversingLabs": 2, "watchTowr Labs": 3,
    "Google Cloud Threat Intelligence": 3, "CrowdStrike": 2, "Volexity": 3,
    "NVISO Labs": 2, "PortSwigger Research": 1, "Hackmageddon": 1,
    "Elastic Security Labs": 2, "Sekoia": 2, "Recorded Future": 2,
    "Zscaler ThreatLabz (Red Canary)": 2, "GreyNoise": 2, "Citizen Lab": 2,
    "Symantec (Broadcom)": 2, "HP Wolf Security": 2, "Moonlock": 2, "Silent Push": 2,
    "Cyble": 2, "SOCRadar": 2, "ThreatMon": 2, "Cofense": 2, "Forescout": 2,
    "Darktrace": 2, "Morphisec": 2,
    "Trail of Bits": 2, "Quarkslab": 2, "Telekom Security": 2, "Praetorian": 2,
    "Fuzzing Labs": 2, "InfoStealers": 2, "Kevin Beaumont (Medium)": 2, "Binary Ninja": 2,
    "CIS Advisories": 2, "SOC Prime": 2, "0patch Blog": 2,
    "Canadian Centre for Cyber Security": 2, "NHS Digital Cyber Alerts": 2,
    "Linux kernel CVE announcements": 2, "Kaspersky ICS CERT": 2, "RIA (Estonia)": 2,
    "Flashpoint": 2, "F5 Labs": 2, "SpecterOps": 2, "Datadog Security Labs": 2,
    "WithSecure": 2, "LevelBlue SpiderLabs": 2, "Nextron Systems": 2, "Adversa AI": 2,
    "Apple Security Research": 2, "OpenSSF": 2, "Shielder": 2, "SecureLayer7": 2,
    "Uptycs": 2, "runZero": 2, "Embee Research": 2, "Resecurity": 2, "Criminal IP": 2,
    "Stormshield": 2, "Detectify Labs": 2, "AttackIQ": 2, "MITRE ATT&CK": 2,
    "TrustedSec": 2, "Bishop Fox": 2, "Compass Security": 2, "Embrace The Red": 2,
    "Huntress": 2, "Fortinet Threat Research": 2, "Didier Stevens": 2,
    "Windows Incident Response": 2, "Cyber Threat Alliance": 2,
    "Splunk Security Announcements": 3, "Oracle Security Alerts": 3,
    "NetSPI": 2, "FourCore": 2, "Lenny Zeltser": 2, "JerryGamblin": 2,
    "ITRES Labs": 2, "it4sec": 2, "cocomelonc": 2, "CVE Program Blog": 2,
    "Zataz": 1, 
    "Bellingcat": 1, "Risky Business": 2, "Troy Hunt": 2,
    "Schneier on Security": 1, "DoublePulsar": 2, "Pen Test Partners": 1,
    "Mastodon (infosec)": 1,
}

# Les avis OT de Siemens valent une alerte fournisseur : le flux RSS repond 403, mais le flux
# CSAF publie le meme contenu en JSON.
SOURCE_WEIGHTS[SOURCE_SIEMENS] = 3
# Meme poids que CISA KEV : une exploitation confirmee, avec preuve et date.
SOURCE_WEIGHTS[SOURCE_VULNCHECK] = 3
# Revendications d'extorsion non confirmées : poids prudent, insuffisant seules pour une alerte.
SOURCE_WEIGHTS[SOURCE_RANSOMFEED] = 1
SOURCE_WEIGHTS[SOURCE_THREATCLUSTER] = 1
# Poids de base 2. Le collecteur agrège par famille et calcule un score numérique de
# volume (≥50 échantillons distincts/24 h donne accès au seuil d'alerte) ; un échantillon
# étiqueté n'est ni une compromission confirmée ni une exploitation.
SOURCE_WEIGHTS[SOURCE_MALWAREBAZAAR] = 2
# Allégations d'extorsion non confirmées : utiles au recoupement dans le rapport, mais
# jamais une alerte à elles seules, quels que soient les mots du texte tiers ou un bonus.
SOURCES_REVENDICATION_SEULES = frozenset({SOURCE_RANSOMFEED, SOURCE_THREATCLUSTER})
# Un pulse OTX est du texte communautaire non verifie : jamais une alerte a lui seul,
# meme si un enrichissement ulterieur lui ajoutait des signaux.
SOURCES_SANS_ALERTE_SEULE = SOURCES_REVENDICATION_SEULES | {SOURCE_OTX}
# Pulses OTX : poids fixe 1, aucun signal textuel ne fabrique le score.
SOURCE_WEIGHTS[SOURCE_OTX] = 1
# VulDB : nouvelles CVE critiques, poids fixe 1 et aucune alerte seule. Le texte du flux
# ne fabrique ni score, ni TTP, ni acteur ; la licence accompagne le nom de la source.
SOURCE_WEIGHTS[SOURCE_VULDB] = 1
SOURCES_SANS_ALERTE_SEULE |= {SOURCE_VULDB}
# Signatures IPS FortiGuard : un lot de signatures n'est pas une divulgation. Poids fixe 2,
# aucun signal textuel ne fabrique le score, et jamais une alerte a lui seul (essai du
# 2 janvier 2027 : on mesure d'abord ce qu'il apporte dans le rapport).
SOURCE_WEIGHTS[SOURCE_IPS] = 2
SOURCES_SANS_ALERTE_SEULE |= {SOURCE_IPS}


def _normaliser_titre(titre: str) -> str:
    """Un titre tient sur une ligne : retours et indentation d'un flux ne sont pas du sens.

    Le rendu texte, la synthese de l'application et le PDF relisent le rapport ligne par
    ligne. Un <title> replie pouvait ainsi ressembler a une priorite, une URL ou une section.
    """
    return re.sub(r"\s+", " ", str(titre or "")).strip()


@dataclass
class Article:
    source: str
    title: str
    link: str
    date: datetime
    category: str = ALERTS
    detail: str = ""
    tags: str = ""
    score: int = 0
    severity: str = ""
    countries: tuple[str, ...] = ()                    # pays de l'empreinte IBM cités
    stack: tuple[str, ...] = ()                        # produits de ta stack cités (Box, Slack…)
    cves: tuple = ()                                   # CVE distinctes citées (titre + résumé)
    ttps: tuple[str, ...] = ()                         # techniques MITRE ATT&CK détectées
    actors: tuple[str, ...] = ()                       # acteurs canoniques détectés
    atlas: tuple[str, ...] = ()                        # techniques MITRE ATLAS (fiches Orca)
    epss: float | None = None                          # probabilité d'exploitation (0 à 1)
    cvss: float | None = None                          # gravité technique (0 à 10)
    product: str | None = None                         # éditeur et produit visés (issu du CPE NVD)
    corroborated: int = 0                              # sources distinctes ayant couvert la CVE
    corroborated_forts: int = 0                        # dont sources de poids >= 3
    also_covered: list[tuple[str, str]] = field(default_factory=list)  # (source, lien) de la même CVE
    orca: dict = field(default_factory=dict)          # preuve et classement d'une fiche Orca
    incident_officiel: bool = False                   # divulgation d'incident d'un editeur officiel
    # --- score fantôme (phase 3) : mesures sans effet sur score, severity ou alertes ---
    signaux_texte: dict[str, int] = field(default_factory=dict, repr=False)
    volume: int = 0                                  # cardinalité d'un groupe (départage les scores égaux)
    gravite_externe: int = 0                         # GitHub severity critical/high/moderate
    contexte_score: int = 0                          # base non textuelle du collecteur
    exploitation_externe: str = ""                   # confirmee | poc
    # Preuves CIRCL conservees pour le seul score fantome (jamais pour le score reel).
    circl_exploitation_confirmee: bool = False       # source operateur (Shadowserver, CIRCL KEV)
    circl_poc: bool = False                          # published-proof-of-concept
    rancon_confirmee: bool = False                   # Known/ransomware confirmé, hors tag HIBP
    ssvc: dict[str, str] = field(default_factory=dict)
    corroboration_independante: int = 0
    score_fantome: int = 0
    detail_score_fantome: dict[str, int] = field(default_factory=dict)
    #: Scores CVSS par version (« v4.0 », « v3.1 »…). Une fiche peut valoir 6.9 en v4 et 7.3 en
    #: v3.1 : afficher la seule version la plus recente cacherait le franchissement de seuil.
    cvss_versions: dict[str, float] = field(default_factory=dict)
    #: Personnes, comptes ou fiches exposés annoncés par le titre (0 = non annoncé).
    ampleur: int = 0
    #: Fuite correspondante dans le registre Have I Been Pwned (nom, comptes, date). Une
    #: revendication qui s'y trouve est vérifiée sur les données ; une revendication absente
    #: n'est qu'une annonce. Rien n'est écrit ici sans correspondance.
    fuite_verifiee: dict = field(default_factory=dict)
    #: Redactions independantes ayant raconte le meme evenement (voir `regrouper_dossiers`).
    #: 0 ou 1 = une seule redaction ; 2 et plus = recoupement, ce qui fait un vrai probleme.
    voix_independantes: int = 0
    #: Entite du dossier (« prada », « d0wnp0ur »), pour l'affichage et le diagnostic.
    dossier: str = ""

    def __post_init__(self) -> None:
        # Point unique : tous les collecteurs RSS et API passent par ce constructeur.
        self.title = _normaliser_titre(self.title)


# --- Mémoire des articles déjà envoyés --------------------------------------
def load_seen_links() -> list[str]:
    """Liste ORDONNÉE (du plus ancien au plus récent) : permet de tronquer proprement."""
    try:
        data = json.loads(Path(SEEN_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        log.warning("seen.json unreadable (%s): starting from scratch", exc)
        return []
    return [str(x) for x in data] if isinstance(data, list) else []


def _write_json_atomic(path: str | Path, data) -> bool:
    """Écrit un JSON via un fichier temporaire puis os.replace (atomique).

    Le temporaire est unique (`mkstemp`) : deux ecrivains sur le meme fichier ne peuvent plus
    entrelacer leurs octets dans un `path.tmp` commun, ce qui laissait un `seen.json` ou un
    `alertes_envoyees.json` illisible. Le renommage est rendu durable sur POSIX.
    """
    cible = Path(path)
    provisoire = ""
    try:
        fd, provisoire = tempfile.mkstemp(prefix=cible.name + ".", suffix=".tmp", dir=cible.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
            f.flush()
            os.fsync(f.fileno())
        os.replace(provisoire, cible)
        provisoire = ""
        if os.name == "posix":
            # Un systeme de fichiers qui refuse le fsync d'un dossier (CIFS, FUSE, 9p) ne
            # doit pas transformer un remplacement deja effectue en echec.
            with contextlib.suppress(OSError):
                d = os.open(cible.parent, os.O_RDONLY)
                try:
                    os.fsync(d)
                finally:
                    os.close(d)
        return True
    except OSError as exc:
        log.warning("Cannot write %s: %s", cible, exc)
        if provisoire:
            with contextlib.suppress(OSError):
                os.unlink(provisoire)
        return False


def save_seen_links(previous: list[str], new_links: list[str]) -> None:
    known = set(previous)
    merged = previous + [link for link in new_links if link not in known]
    _write_json_atomic(SEEN_FILE, merged[-SEEN_MAX:])


# --- Statistiques historiques (SQLite) --------------------------------------
# Les noms de colonnes restent en français : les bases déjà commitées dans le dépôt
# doivent rester lisibles sans migration.
DB_SCHEMA_VERSION = 4
#: Historique de sante : nombre borne de passages conserves dans source_runs.
SOURCE_RUNS_MAX_PASSAGES = 720


class ErreurMigration(RuntimeError):
    """La base n'a pas pu être amenée à la version attendue, sans être laissée à moitié."""


def _migration_1(conn: sqlite3.Connection) -> None:
    """Socle historique : mêmes tables qu'avant, sans les colonnes ajoutées ensuite."""
    for requete in (
        """CREATE TABLE IF NOT EXISTS articles (
            lien TEXT PRIMARY KEY, vu_le TEXT NOT NULL, source TEXT, categorie TEXT,
            titre TEXT, score INTEGER, criticite TEXT, nb_cves INTEGER, ransomware INTEGER
        )""",
        """CREATE TABLE IF NOT EXISTS cves (
            cve TEXT PRIMARY KEY, vue_le TEXT NOT NULL, epss REAL, cvss REAL,
            kev INTEGER DEFAULT 0
        )""",
        """CREATE TABLE IF NOT EXISTS meta (
            cle TEXT PRIMARY KEY, valeur TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS sources (
            nom TEXT PRIMARY KEY, url TEXT, categorie TEXT, poids INTEGER,
            dernier_ok TEXT, dernier_article TEXT,
            erreurs_consecutives INTEGER DEFAULT 0,
            type_erreur TEXT, derniere_erreur TEXT, total_articles INTEGER DEFAULT 0
        )""",
        "CREATE INDEX IF NOT EXISTS idx_articles_date ON articles(vu_le)",
        "CREATE INDEX IF NOT EXISTS idx_cves_date ON cves(vue_le)",
    ):
        conn.execute(requete)


def _migration_2(conn: sqlite3.Connection) -> None:
    """Colonnes ajoutées depuis : signaux rançongiciel, produit visé, adresse candidate."""
    colonnes_cves = {row[1] for row in conn.execute("PRAGMA table_info(cves)")}
    if "ransomware" not in colonnes_cves:
        conn.execute("ALTER TABLE cves ADD COLUMN ransomware INTEGER DEFAULT 0")
    if "produit" not in colonnes_cves:
        conn.execute("ALTER TABLE cves ADD COLUMN produit TEXT")
    colonnes_sources = {row[1] for row in conn.execute("PRAGMA table_info(sources)")}
    if "candidat" not in colonnes_sources:
        conn.execute("ALTER TABLE sources ADD COLUMN candidat TEXT")


def _migration_3(conn: sqlite3.Connection) -> None:
    """Historique du score fantôme, séparé du score réel qui reste en vigueur."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scores_fantomes (
            lien TEXT NOT NULL,
            jour TEXT NOT NULL,
            source TEXT,
            date_publication TEXT,
            score_reel INTEGER NOT NULL,
            score_fantome INTEGER NOT NULL,
            seuil_alerte INTEGER,
            version INTEGER NOT NULL,
            detail TEXT NOT NULL,
            PRIMARY KEY (lien, jour)
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_scores_fantomes_jour "
                 "ON scores_fantomes(jour)")


def _migration_4(conn: sqlite3.Connection) -> None:
    """Historique borne des resultats par source, sans ecraser le passage precedent."""
    conn.execute(
        """CREATE TABLE IF NOT EXISTS source_runs (
            run_id TEXT NOT NULL,
            mode TEXT NOT NULL,
            nom TEXT NOT NULL,
            etat TEXT NOT NULL,
            tentatives INTEGER NOT NULL DEFAULT 0,
            articles INTEGER NOT NULL DEFAULT 0,
            octets INTEGER NOT NULL DEFAULT 0,
            duree_ms INTEGER NOT NULL DEFAULT 0,
            cache_age_s INTEGER,
            cause TEXT,
            PRIMARY KEY (run_id, nom)
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_source_runs_nom ON source_runs(nom, run_id)")


SQLITE_MIGRATIONS = (_migration_1, _migration_2, _migration_3, _migration_4)


def _sauvegarder_base(conn: sqlite3.Connection, version: int,
                      chemin: str | Path | None = None) -> Path | None:
    """Copie cohérente avant une migration ; None pour une base neuve ou vide."""
    source = Path(DB_FILE if chemin is None else chemin)
    if not source.exists() or source.stat().st_size == 0:
        return None
    horodatage = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    base = source.with_name(f"{source.name}.bak-v{version}-{horodatage}")
    cible = base
    rang = 2
    while cible.exists():
        cible = base.with_name(f"{base.name}-{rang}")
        rang += 1
    try:
        copie = sqlite3.connect(cible)
        try:
            conn.backup(copie)
        finally:
            copie.close()
    except (sqlite3.Error, OSError) as exc:
        with contextlib.suppress(OSError):
            cible.unlink(missing_ok=True)
        raise ErreurMigration(f"sauvegarde impossible avant migration : {exc}") from exc
    return cible


def migrer_base(conn: sqlite3.Connection,
                migrations: tuple | None = None, *,
                sauvegarde: bool = True,
                chemin: str | Path | None = None) -> int:
    """Applique les paliers manquants, dans une transaction par palier.

    `PRAGMA user_version` est la seule autorité. Une base plus récente que ce moteur est
    refusée plutôt qu'écrasée ; une erreur annule le palier courant et laisse les paliers
    déjà validés intacts. Une sauvegarde cohérente est écrite avant toute migration.
    """
    migrations = SQLITE_MIGRATIONS if migrations is None else tuple(migrations)
    cible = len(migrations)
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if version > cible:
        raise ErreurMigration(
            f"base SQLite plus récente que ce moteur (version {version} > {cible})"
        )
    if version < cible and sauvegarde:
        _sauvegarder_base(conn, version, chemin)
    while version < cible:
        conn.commit()
        try:
            conn.execute("BEGIN IMMEDIATE")
            migrations[version](conn)
            conn.execute(f"PRAGMA user_version = {version + 1}")
            conn.commit()
        except Exception as exc:  # noqa: BLE001 - frontière : erreur rendue lisible
            conn.rollback()
            raise ErreurMigration(
                f"migration SQLite {version + 1}/{cible} en échec : {exc}"
            ) from exc
        version += 1
    return version


def open_db() -> sqlite3.Connection | None:
    conn = None
    try:
        existait = Path(DB_FILE).exists()
        conn = sqlite3.connect(DB_FILE)
        migrer_base(conn, sauvegarde=existait)
        ETAT_DB.update(
            open=True,
            schema_version=int(conn.execute("PRAGMA user_version").fetchone()[0]),
        )
        return conn
    except (sqlite3.Error, OSError, ErreurMigration) as exc:
        if conn is not None:
            conn.close()
        ETAT_DB.update(open=False, schema_version=None)
        log.warning("Stats database unavailable (%s): report sent without history", exc)
        return None


def meta_get(conn: sqlite3.Connection | None, cle: str) -> str | None:
    """Table clé/valeur minuscule : retient la date du dernier rapport envoyé."""
    if conn is None:
        return None
    try:
        row = conn.execute("SELECT valeur FROM meta WHERE cle = ?", (cle,)).fetchone()
        return row[0] if row else None
    except sqlite3.Error:
        return None


def meta_set(conn: sqlite3.Connection | None, cle: str, valeur: str) -> None:
    if conn is None:
        return
    try:
        conn.execute(
            "INSERT INTO meta (cle, valeur) VALUES (?, ?) "
            "ON CONFLICT(cle) DO UPDATE SET valeur = excluded.valeur", (cle, valeur))
        conn.commit()
    except sqlite3.Error as exc:
        log.warning("Could not store %s: %s", cle, exc)


def marqueur_lu() -> str | None:
    """Jour du dernier rapport, lu dans le marqueur fichier.

    La garde anti-doublon vivait dans `stats.db` seule : une base verrouillee, en lecture seule,
    pleine ou corrompue la faisait echouer ouverte, et deux creneaux le meme jour envoyaient
    deux courriels identiques. Le marqueur est ecrit atomiquement a cote de la base.
    """
    try:
        data = json.loads(Path(MARQUEUR_DERNIERE_VEILLE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    jour = data.get("date")
    return str(jour) if jour else None


def _marquer_journee(conn: sqlite3.Connection | None, jour: str) -> None:
    """Retient le jour envoye : la base, et le marqueur fichier dans tous les cas.

    La base peut manquer (open_db sans connexion) ou refuser l'ecriture (lecture seule, disque
    plein) ; c'est pourquoi le marqueur est ecrit a chaque envoi, et lu quand la base n'a pas le
    jour. Une base en lecture seule qui a deja servi rend la date d'hier, pas `None` : la garde
    compare donc les deux memoires, et un marqueur d'hier ne bloque rien.
    """
    meta_set(conn, META_DERNIERE_VEILLE, jour)
    if not _write_json_atomic(MARQUEUR_DERNIERE_VEILLE, {"date": jour}):
        log.warning("Marqueur %s non ecrit : si la base a aussi refuse l'ecriture, la garde "
                    "n'a plus aucune memoire pour ce jour", MARQUEUR_DERNIERE_VEILLE)


def record_source_results(conn: sqlite3.Connection | None,
                          resultats: dict[str, tuple[bool, str | None, int]]) -> None:
    """Met à jour l'état de chaque source : une ligne par source, écrasée à chaque run.

    `resultats` associe le nom de la source à (succès, message d'erreur, nombre d'articles).
    On ne garde pas d'historique : seul l'état courant et le compteur d'échecs consécutifs
    comptent, et le statut s'en déduit à la lecture.
    """
    if conn is None or not resultats:
        return
    maintenant = datetime.now(timezone.utc).isoformat()
    try:
        for nom, (ok, erreur, nb) in resultats.items():
            source = next((s for s in RSS_SOURCES if s["name"] == nom), None)
            url = source["url"] if source else ""
            categorie = source["category"] if source else ""
            poids = SOURCE_WEIGHTS.get(nom, 0)
            ligne = conn.execute("SELECT erreurs_consecutives, total_articles, dernier_ok, "
                                 "dernier_article FROM sources WHERE nom = ?", (nom,)).fetchone()
            echecs, total, dernier_ok, dernier_article = ligne or (0, 0, None, None)
            deplace = SOURCE_MOVED.get(nom)
            if ok:
                conn.execute(
                    "INSERT INTO sources (nom, url, categorie, poids, dernier_ok, dernier_article,"
                    " erreurs_consecutives, type_erreur, derniere_erreur, total_articles)"
                    " VALUES (?,?,?,?,?,?,0,?,?,?)"
                    " ON CONFLICT(nom) DO UPDATE SET url=excluded.url,"
                    " categorie=excluded.categorie, poids=excluded.poids,"
                    " dernier_ok=excluded.dernier_ok,"
                    " dernier_article=excluded.dernier_article, erreurs_consecutives=0,"
                    " type_erreur=excluded.type_erreur, derniere_erreur=excluded.derniere_erreur,"
                    " total_articles=excluded.total_articles",
                    (nom, url, categorie, poids, maintenant,
                     SOURCE_FRAICHEUR.get(nom) or (maintenant if nb else dernier_article),
                     "deplace" if deplace else None,
                     f"moved to {deplace}" if deplace else None, total + nb))
            else:
                conn.execute(
                    "INSERT INTO sources (nom, url, categorie, poids, dernier_ok, dernier_article,"
                    " erreurs_consecutives, type_erreur, derniere_erreur, total_articles)"
                    " VALUES (?,?,?,?,?,?,1,?,?,?)"
                    " ON CONFLICT(nom) DO UPDATE SET url=excluded.url,"
                    " categorie=excluded.categorie, poids=excluded.poids,"
                    " erreurs_consecutives = sources.erreurs_consecutives + 1,"
                    " type_erreur=excluded.type_erreur, derniere_erreur=excluded.derniere_erreur",
                    (nom, url, categorie, poids, dernier_ok, dernier_article,
                     _error_kind(erreur), (erreur or "")[:300], total))
        conn.commit()
    except sqlite3.Error as exc:
        log.warning("Could not store source state: %s", exc)


def record_source_runs(conn: sqlite3.Connection | None,
                       outcomes: list[SourceOutcome] | None = None,
                       *, run_id: str | None = None,
                       mode: str | None = None) -> int:
    """Ajoute le resultat de chaque source au passage courant, puis borne l'historique."""
    if conn is None:
        return 0
    valeurs = list(SOURCE_OUTCOMES.values() if outcomes is None else outcomes)
    passage = run_id or str(_EVENEMENT_RUN.get("started_at") or datetime.now(timezone.utc).isoformat())
    genre = mode or str(_EVENEMENT_RUN.get("mode") or "run")
    try:
        conn.executemany(
            "INSERT OR REPLACE INTO source_runs"
            " (run_id, mode, nom, etat, tentatives, articles, octets, duree_ms, cache_age_s, cause)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            [(passage, genre, o.nom, o.etat, int(o.tentatives), int(o.articles), int(o.octets),
              int(o.duree_ms), o.cache_age_s, o.cause) for o in valeurs],
        )
        conn.execute(
            "DELETE FROM source_runs WHERE run_id < COALESCE("
            " (SELECT run_id FROM source_runs GROUP BY run_id ORDER BY run_id DESC"
            "  LIMIT 1 OFFSET ?), '')",
            (SOURCE_RUNS_MAX_PASSAGES - 1,),
        )
        conn.commit()
        return len(valeurs)
    except sqlite3.Error as exc:
        log.warning("Could not store source run history: %s", exc)
        return 0


def historique_source_runs(conn: sqlite3.Connection | None, nom: str | None = None,
                           limite: int = 100) -> list[dict]:
    """Retourne les derniers passages, du plus recent au plus ancien, bornes a `limite`."""
    if conn is None:
        return []
    plafond = max(1, min(int(limite), SOURCE_RUNS_MAX_PASSAGES * max(1, len(RSS_SOURCES) + 20)))
    try:
        if nom is None:
            rows = conn.execute(
                "SELECT run_id,mode,nom,etat,tentatives,articles,octets,duree_ms,cache_age_s,cause"
                " FROM source_runs ORDER BY run_id DESC, nom LIMIT ?", (plafond,))
        else:
            rows = conn.execute(
                "SELECT run_id,mode,nom,etat,tentatives,articles,octets,duree_ms,cache_age_s,cause"
                " FROM source_runs WHERE nom = ? ORDER BY run_id DESC LIMIT ?", (nom, plafond))
        cles = ("run_id", "mode", "nom", "etat", "tentatives", "articles", "octets",
                "duree_ms", "cache_age_s", "cause")
        return [dict(zip(cles, row, strict=True)) for row in rows]
    except sqlite3.Error:
        return []


def sources_silencieuses_historique(conn: sqlite3.Connection | None, *,
                                    passages: int = 3) -> list[str]:
    """Sources actives dont les `passages` derniers essais OK n'ont produit aucun article."""
    if conn is None or passages < 1:
        return []
    actives = {s["name"] for s in RSS_SOURCES if not s.get("disabled")}
    muettes = []
    try:
        for nom in sorted(actives):
            derniers = conn.execute(
                "SELECT etat, articles FROM source_runs WHERE nom = ?"
                " ORDER BY run_id DESC LIMIT ?", (nom, passages)).fetchall()
            if len(derniers) == passages and all(e == "ok" and a == 0 for e, a in derniers):
                muettes.append(nom)
    except sqlite3.Error:
        return []
    return muettes


def prune_orphan_sources(conn: sqlite3.Connection | None) -> int:
    """Supprime les lignes des sources qui ne sont plus dans le code.

    Sans ça, une source renommée ou retirée garde sa ligne et continue d'apparaître dans le
    bandeau des mois après sa disparition — c'est ce qui est arrivé à « CERT-FR alertes ».
    """
    if conn is None:
        return 0
    connues = tuple(s["name"] for s in RSS_SOURCES)
    if not connues:
        return 0
    try:
        avant = conn.execute("SELECT count(*) FROM sources").fetchone()[0]
        conn.execute("DELETE FROM sources WHERE nom NOT IN (%s)" % ",".join("?" * len(connues)),
                     connues)
        conn.commit()
        return max(0, avant - conn.execute("SELECT count(*) FROM sources").fetchone()[0])
    except sqlite3.Error as exc:
        log.warning("Could not prune orphan sources: %s", exc)
        return 0


def _error_kind(erreur: str | None) -> str:
    """Classe un message d'erreur pour que la lecture n'ait pas à le réanalyser."""
    texte = (erreur or "").lower()
    if "301" in texte or "302" in texte:
        return "deplace"
    if ("401" in texte or "unauthorized" in texte
            or "jeton refuse" in texte or "jeton refusé" in texte
            or "cle invalide" in texte or "clé invalide" in texte):
        return "auth"
    if ("429" in texte or "quota" in texte or "rate limit" in texte
            or "too many requests" in texte):
        return "quota"
    if "403" in texte or "waf" in texte or "cloudflare" in texte or "incapsula" in texte:
        return "waf"
    if "bloque" in texte or "bloqué" in texte:
        return "bloque"
    if "404" in texte or "410" in texte:
        return "disparu"
    if ("timeout" in texte or "timed out" in texte or "délai dépassé" in texte
            or "delai depasse" in texte):
        return "reseau"
    if ("connectionerror" in texte or "injoignable" in texte
            or "max retries" in texte or "connection" in texte):
        return "reseau"
    if "vide" in texte or "empty" in texte:
        return "vide"
    return "autre"


def source_statuses(conn: sqlite3.Connection | None, today: datetime) -> list[dict]:
    """État déduit de chaque source : jamais stocké, donc jamais périmé.

    Le silence se juge par rapport au rythme propre de la source : une publication mensuelle
    n'est pas « muette » après vingt jours, alors qu'une source quotidienne l'est après trois.
    """
    if conn is None:
        return []
    try:
        lignes = list(conn.execute(
            "SELECT nom, url, dernier_ok, dernier_article, erreurs_consecutives,"
            " type_erreur, derniere_erreur, total_articles, candidat FROM sources"))
        cadences = {}
        for source, dates in conn.execute(
                "SELECT source, GROUP_CONCAT(DISTINCT substr(vu_le,1,10)) FROM articles"
                " GROUP BY source"):
            jours = sorted({d for d in (dates or "").split(",") if d})
            if len(jours) >= 3:
                ecarts = [(datetime.fromisoformat(b).date() - datetime.fromisoformat(a).date()).days
                          for a, b in zip(jours, jours[1:], strict=False)]
                ecarts = [e for e in ecarts if e > 0]
                if ecarts:
                    cadences[source] = sorted(ecarts)[len(ecarts) // 2]
    except sqlite3.Error:
        return []

    etats = []
    desactivees = {s["name"] for s in RSS_SOURCES if s.get("disabled")}
    for (nom, url, _dernier_ok, dernier_article, echecs, type_erreur, erreur,
         total, candidat) in lignes:
        # Une source volontairement suspendue n'est ni en panne ni a relancer : son ancienne
        # ligne de sante reste en base pour un reactivation future, mais ne doit plus etre
        # comptee, ni affichee dans le bandeau, ni envoyer le moteur chercher une autre URL.
        if nom in desactivees:
            continue
        cadence = cadences.get(nom, 1)
        seuil = max(7, cadence * 3)
        age_article = None
        if dernier_article:
            try:
                age_article = (today.date() - datetime.fromisoformat(dernier_article[:19]).date()).days
            except ValueError:
                age_article = None
        # Un déplacement passe avant tout : le correctif est connu et tient en une ligne d'URL.
        if type_erreur == "deplace":
            statut = "moved"
        elif echecs >= 3:
            statut = "dead"
        elif echecs >= 1 and type_erreur in {"bloque", "auth", "quota", "waf"}:
            statut = "blocked"
        elif echecs >= 1:
            statut = "flaky"
        elif age_article is not None and age_article >= seuil:
            statut = "quiet"
        else:
            statut = "active"
        etats.append({
            "nom": nom, "url": url, "statut": statut, "echecs": echecs,
            "type_erreur": type_erreur, "erreur": erreur, "total": total,
            "age_article": age_article, "cadence": cadence, "candidat": candidat,
        })
    ordre = {"dead": 0, "moved": 1, "blocked": 2, "flaky": 3, "quiet": 4, "active": 5}
    return sorted(etats, key=lambda e: (ordre.get(e["statut"], 9), -(e["echecs"] or 0), e["nom"]))


def feed_search_url(nom: str) -> str:
    """Lien de recherche pour retrouver le flux d'une source que le bot n'a pas suivi.

    La requête utile n'est pas « où est passé X » : un moteur répond mieux au nom exact de la
    source suivi de « RSS feed ». Le suffixe entre parenthèses est retiré, car « Mandiant
    (GTIG) » ne renvoie presque rien alors que « Mandiant » trouve la page en premier.
    """
    propre = re.sub(r"\s*\([^)]*\)\s*$", "", nom).strip() or nom
    return "https://www.google.com/search?q=" + quote_plus(f'"{propre}" RSS feed')


def source_label(etat: dict) -> str:
    """Libellé court d'une source en panne, pour le bandeau.

    Un déplacement affiche la nouvelle adresse : c'est le correctif, autant le donner tel quel.
    """
    nom = etat.get("nom", "?")
    if etat.get("statut") == "moved":
        cible = (etat.get("erreur") or "").replace("moved to ", "").strip()
        return f"{nom} → {cible}" if cible else f"{nom} (moved)"
    if etat.get("candidat"):
        return f"{nom} (dead) → feed found: {etat['candidat']}"
    echecs = etat.get("echecs") or 0
    return f"{nom} ({etat.get('statut')}, {echecs} run{'s' if echecs > 1 else ''})"


def load_cvss_cache(conn: sqlite3.Connection | None) -> dict[str, float]:
    """CVSS déjà connus : évite de ré-interroger le NVD (limité en débit)."""
    if conn is None:
        return {}
    try:
        return {c: float(s) for c, s in conn.execute("SELECT cve, cvss FROM cves WHERE cvss IS NOT NULL")}
    except sqlite3.Error:
        return {}


def load_products(conn: sqlite3.Connection | None) -> dict[str, str]:
    """Produits déjà connus : un CVE vu hier n'a pas besoin d'être réinterrogé pour son CPE."""
    if conn is None:
        return {}
    try:
        return {c: p for c, p in conn.execute(
            "SELECT cve, produit FROM cves WHERE produit IS NOT NULL AND produit != ''")}
    except sqlite3.Error:
        return {}


def store_stats(conn: sqlite3.Connection | None, groups: dict[str, list[Article]],
                infos: dict[str, dict], today: str) -> None:
    if conn is None:
        return
    try:
        articles = [a for v in groups.values() for a in v]
        cutoff = (datetime.fromisoformat(today) - timedelta(days=DB_RETENTION_DAYS)).date().isoformat()
        conn.executemany(
            "INSERT OR IGNORE INTO articles "
            "(lien, vu_le, source, categorie, titre, score, criticite, nb_cves, ransomware) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            [(a.link, today, a.source, a.category, a.title, a.score, a.severity,
              len(a.cves), int("🔥" in a.tags)) for a in articles],
        )
        try:
            conn.execute("SAVEPOINT scores_fantomes")
            conn.executemany(
                "INSERT INTO scores_fantomes "
                "(lien, jour, source, date_publication, score_reel, score_fantome, seuil_alerte, "
                "version, detail) VALUES (?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(lien, jour) DO UPDATE SET source=excluded.source, "
                "date_publication=excluded.date_publication, score_reel=excluded.score_reel, "
                "score_fantome=excluded.score_fantome, seuil_alerte=excluded.seuil_alerte, "
                "version=excluded.version, detail=excluded.detail",
                [(a.link, today, a.source, a.date.isoformat() if hasattr(a.date, "isoformat")
                  else str(a.date), int(a.score), int(a.score_fantome), int(_alert_floor(a)),
                  SCORE_FANTOME_VERSION,
                  json.dumps(a.detail_score_fantome, sort_keys=True, separators=(",", ":")))
                 for a in articles],
            )
            conn.execute("DELETE FROM scores_fantomes WHERE jour < ?", (cutoff,))
            conn.execute("RELEASE scores_fantomes")
        except sqlite3.Error as exc:
            # Le score fantôme est une mesure : une table absente ou abîmée ne doit pas
            # laisser une transaction réelle partielle, ni empêcher les statistiques réelles.
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK TO scores_fantomes")
                conn.execute("RELEASE scores_fantomes")
            log.warning("Shadow score history not stored: %s", exc)
        # La CVE d'une entrée KEV est celle de son titre (la description peut en citer d'autres)
        kev = {c for a in articles if a.source == SOURCE_KEV for c in extract_cves(a.title)}
        ransom = {c for a in articles if a.source == SOURCE_KEV and "🔥" in a.tags
                  for c in extract_cves(a.title)}
        conn.executemany(
            "INSERT INTO cves (cve, vue_le, epss, cvss, kev, ransomware, produit)"
            " VALUES (?,?,?,?,?,?,?) "
            "ON CONFLICT(cve) DO UPDATE SET "
            "epss=COALESCE(excluded.epss, cves.epss), cvss=COALESCE(excluded.cvss, cves.cvss), "
            "kev=MAX(COALESCE(cves.kev, 0), excluded.kev), "
            "ransomware=MAX(COALESCE(cves.ransomware, 0), excluded.ransomware), "
            "produit=COALESCE(excluded.produit, cves.produit)",
            [(c, today, i.get("epss"), i.get("cvss"), int(c in kev), int(c in ransom),
              i.get("produit")) for c, i in infos.items()],
        )
        conn.execute("DELETE FROM articles WHERE vu_le < ?", (cutoff,))
        # On garde les CVE KEV : elles servent aux rappels et au classement des fournisseurs.
        conn.execute("DELETE FROM cves WHERE vue_le < ? AND COALESCE(kev, 0) = 0", (cutoff,))
        conn.commit()
    except (sqlite3.Error, ValueError) as exc:
        with contextlib.suppress(sqlite3.Error):
            conn.rollback()
        log.warning("Could not store statistics: %s", exc)


def _kendall_tau_b(reels: list[int], fantomes: list[int]) -> float | None:
    """Tau-b déterministe, ex æquo traités sans les surévaluer."""
    concordants = discordants = exaequo_reel = exaequo_fantome = 0
    for i in range(len(reels)):
        for j in range(i + 1, len(reels)):
            dr = reels[i] - reels[j]
            df = fantomes[i] - fantomes[j]
            if dr == 0 and df == 0:
                continue
            if dr == 0:
                exaequo_reel += 1
            elif df == 0:
                exaequo_fantome += 1
            elif (dr > 0) == (df > 0):
                concordants += 1
            else:
                discordants += 1
    denominateur = (
        (concordants + discordants + exaequo_reel)
        * (concordants + discordants + exaequo_fantome)
    ) ** 0.5
    return (concordants - discordants) / denominateur if denominateur else None


def comparer_scores_fantomes(conn: sqlite3.Connection | None,
                             depuis: str | None = None, jusqu: str | None = None,
                             *, k: int = 20, version: int = SCORE_FANTOME_VERSION) -> dict:
    """Compare, jour par jour, classement réel et classement fantôme sans changer aucun seuil.

    La comparaison ne commence qu'aux jours écrits par la table v3 : aucun historique
    rétroactif n'est inventé. `k` borne le top comparé ; les ex æquo sont départagés par
    date de publication puis lien, comme le classement du rapport.
    """
    k = max(1, int(k))
    vide = {
        "n": 0, "jours": [], "k": k, "version": version,
        "overlap_moyen": 0.0, "tau_moyen": None, "jours_avec_tau": 0,
        "categories_moyennes": {}, "montees": 0, "descentes": 0,
    }
    if conn is None:
        return vide
    requete = (
        "SELECT jour, lien, source, date_publication, score_reel, score_fantome, "
        "seuil_alerte, detail FROM scores_fantomes WHERE version = ?"
    )
    parametres: list = [version]
    if depuis is not None:
        requete += " AND jour >= ?"
        parametres.append(str(depuis))
    if jusqu is not None:
        requete += " AND jour <= ?"
        parametres.append(str(jusqu))
    requete += " ORDER BY jour, lien"
    try:
        lignes = conn.execute(requete, parametres).fetchall()
    except sqlite3.Error as exc:
        log.warning("Comparaison des scores fantomes impossible : %s", exc)
        return vide
    par_jour: dict[str, list[dict]] = {}
    for (jour, lien, source, date_pub, reel, fantome, seuil, brut) in lignes:
        try:
            detail = json.loads(brut) if isinstance(brut, (str, bytes)) else {}
        except ValueError:
            detail = {}
        if not isinstance(detail, dict):
            detail = {}
        par_jour.setdefault(str(jour), []).append({
            "lien": str(lien), "source": str(source or ""),
            "date_publication": str(date_pub or ""), "score_reel": int(reel),
            "score_fantome": int(fantome), "seuil_alerte": (
                int(seuil) if seuil is not None else ALERT_THRESHOLD),
            "detail": detail,
        })

    def classement(articles: list[dict], cle: str) -> list[dict]:
        par_lien = sorted(articles, key=lambda a: a["lien"])
        par_date = sorted(par_lien, key=lambda a: a["date_publication"], reverse=True)
        return sorted(par_date, key=lambda a: a[cle], reverse=True)

    jours: list[dict] = []
    total = 0
    overlaps: list[float] = []
    taus: list[float] = []
    somme_detail: Counter[str] = Counter()
    for jour, articles in par_jour.items():
        total += len(articles)
        reel = classement(articles, "score_reel")
        fantome = classement(articles, "score_fantome")
        kk = min(k, len(articles))
        top_reel = {a["lien"] for a in reel[:kk]}
        top_fantome = {a["lien"] for a in fantome[:kk]}
        overlap = len(top_reel & top_fantome) / kk if kk else 0.0
        tau = _kendall_tau_b([a["score_reel"] for a in articles],
                             [a["score_fantome"] for a in articles])
        transitions: dict[str, list[str]] = {
            "franchissent_critique": [], "quittent_critique": [],
            "franchissent_important": [], "quittent_important": [],
            "franchissent_alerte": [], "quittent_alerte": [],
        }
        for a in articles:
            score_detail = a["detail"]
            for cle, points in score_detail.items():
                if cle in CATEGORIES_SCORE_FANTOME and isinstance(points, int):
                    somme_detail[cle] += points
            for nom, seuil in (("critique", CRITICAL_THRESHOLD),
                               ("important", IMPORTANT_THRESHOLD),
                               ("alerte", a["seuil_alerte"])):
                avant = a["score_reel"] >= seuil
                apres = a["score_fantome"] >= seuil
                if apres and not avant:
                    transitions[f"franchissent_{nom}"].append(a["lien"])
                elif avant and not apres:
                    transitions[f"quittent_{nom}"].append(a["lien"])
        jours.append({"jour": jour, "n": len(articles), "k": kk,
                      "overlap": round(overlap, 4),
                      "tau": round(tau, 4) if tau is not None else None,
                      **{cle: len(valeurs) for cle, valeurs in transitions.items()},
                      "transitions": transitions})
        overlaps.append(overlap)
        if tau is not None:
            taus.append(tau)
    categories = sorted(
        [(cle, round(somme_detail[cle] / total, 3)) for cle in CATEGORIES_SCORE_FANTOME
         if somme_detail[cle]],
        key=lambda item: (-item[1], item[0]),
    )
    return {
        "n": total, "jours": jours, "k": k, "version": version,
        "overlap_moyen": round(sum(overlaps) / len(overlaps), 4) if overlaps else 0.0,
        "tau_moyen": round(sum(taus) / len(taus), 4) if taus else None,
        "jours_avec_tau": len(taus),
        "categories_moyennes": dict(categories),
        "montees": sum(j["franchissent_critique"] + j["franchissent_important"]
                       + j["franchissent_alerte"] for j in jours),
        "descentes": sum(j["quittent_critique"] + j["quittent_important"]
                         + j["quittent_alerte"] for j in jours),
    }


def sync_kev(conn: sqlite3.Connection | None, vulns: list[dict]) -> None:
    """Aligne la base sur le catalogue KEV complet.

    Une CVE vue d'abord dans un article puis entrée au KEV est marquée kev=1 (et ransomware=1 si le
    CISA le signale), même si l'entrée KEV elle-même n'a pas été affichée."""
    if conn is None or not vulns:
        return
    try:
        conn.executemany(
            "UPDATE cves SET kev=1, ransomware=MAX(COALESCE(ransomware, 0), ?) WHERE cve=?",
            [(int(v.get("knownRansomwareCampaignUse") == "Known"), str(v["cveID"]).upper())
             for v in vulns if isinstance(v, dict) and v.get("cveID")],
        )
        conn.commit()
    except sqlite3.Error as exc:
        log.warning("KEV synchronization failed: %s", exc)


def _oldest_cve_year(cves) -> int | None:
    """Année de la plus ancienne CVE citée, lue dans l'identifiant (CVE-2022-1234 → 2022)."""
    annees = []
    for cve in cves:
        morceaux = str(cve).split("-")
        if len(morceaux) >= 2 and morceaux[1].isdigit():
            annees.append(int(morceaux[1]))
    return min(annees) if annees else None


def kev_reminders(conn: sqlite3.Connection | None, session: requests.Session, today: str,
                  already_shown: set[str], n: int = REMINDERS_N, max_days: int = REMINDERS_DAYS,
                  min_days: int = REMINDERS_MIN_DAYS,
                  epss_min: float = REMINDERS_EPSS_MIN) -> list[dict]:
    """CVE du KEV vues pour la 1re fois il y a 1 à `max_days` jours et toujours dangereuses.

    « Dangereuse » = EPSS du jour >= epss_min, ou utilisée par des ransomwares. L'EPSS est
    re-téléchargé (il évolue chaque jour). `days` = ancienneté de la 1re mention dans CE rapport."""
    if conn is None:
        return []
    try:
        now = datetime.fromisoformat(today).date()
        start = (now - timedelta(days=max_days)).isoformat()
        rows = conn.execute(
            "SELECT cve, vue_le, COALESCE(ransomware, 0) FROM cves "
            "WHERE kev=1 AND vue_le < ? AND vue_le >= ?", (today, start)).fetchall()
    except (sqlite3.Error, ValueError) as exc:
        log.warning("Reminders unavailable: %s", exc)
        return []
    # « Vue il y a deux jours » n'est pas un rappel : on ne retient que ce qui a déjà vieilli.
    plancher = (now - timedelta(days=min_days)).isoformat()
    rows = [row for row in rows
            if row[0] not in already_shown and str(row[1]) <= plancher]
    if not rows:
        return []
    epss = fetch_epss(session, [cve for cve, _, _ in rows])
    reminders = []
    for cve, seen_on, ransom in rows:
        probability = epss.get(cve)
        if not ransom and (probability is None or probability < epss_min):
            continue
        reminders.append({
            "cve": cve,
            "days": (now - datetime.fromisoformat(seen_on).date()).days,
            "epss": probability,
            "ransomware": bool(ransom),
        })
    reminders.sort(key=lambda r: (r["ransomware"], r["epss"] or 0.0), reverse=True)
    return reminders[:n]


SEUIL_COMPARAISON = 21   # jours d'historique necessaires avant d'afficher un ecart
JOURS_AMORCAGE = 3       # jours ignores au demarrage : la base est vide, tout y est « nouveau »


def _mediane(valeurs: list[int]) -> float:
    """Mediane, pas moyenne : un jour a 375 articles ne doit pas piloter la tendance."""
    if not valeurs:
        return 0.0
    triees = sorted(valeurs)
    milieu = len(triees) // 2
    if len(triees) % 2:
        return float(triees[milieu])
    return (triees[milieu - 1] + triees[milieu]) / 2


def weekly_stats(conn: sqlite3.Connection | None, today: str) -> dict | None:
    """L'activite recente, et un ecart avec le mois precedent seulement s'il veut dire quelque chose.

    Trois precisions qui manquaient :

    - la periode d'amorcage est ignoree. La premiere journee d'une veille qui deduplique compte
      chaque article comme nouveau, parce que la base est vide, puis plus jamais : le 23 novembre
      a 375 articles quand les jours suivants en comptent 116 a 290 ;
    - les totaux sont remplaces par des medianes de la serie quotidienne, un pic isole ne
      deplace donc plus le chiffre ;
    - aucun ecart n'est affiche avant SEUIL_COMPARAISON jours d'historique : comparer une semaine
      a une semaine vide n'est pas une tendance.
    """
    if conn is None:
        return None
    try:
        now = datetime.fromisoformat(today).date()
        d7 = (now - timedelta(days=7)).isoformat()
        d21 = (now - timedelta(days=28)).isoformat()

        def window(start: str, end: str) -> dict:
            total, crit, imp = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(criticite='🔴'),0), COALESCE(SUM(criticite='🟠'),0) "
                "FROM articles WHERE vu_le >= ? AND vu_le < ?", (start, end)).fetchone()
            cves = conn.execute(
                "SELECT COUNT(*) FROM cves WHERE vue_le >= ? AND vue_le < ?", (start, end)).fetchone()[0]
            return {"articles": total, "critical": crit, "important": imp, "cves": cves}

        jours = conn.execute(
            "SELECT vu_le, COUNT(*), COALESCE(SUM(criticite='🔴'),0) FROM articles "
            "GROUP BY vu_le ORDER BY vu_le").fetchall()
        if len(jours) < 2:
            return None

        # La serie utile : tout sauf les premiers jours, qui ne mesurent que le remplissage.
        series = [(jour, n, rouges) for jour, n, rouges in jours][JOURS_AMORCAGE:]
        if not series:
            return None

        recents = [(jour, n, r) for jour, n, r in series if jour >= d7]
        anciens = [(jour, n, r) for jour, n, r in series if d21 <= jour < d7]
        if not recents:
            return None

        jours_actifs = len(series)
        comparable = jours_actifs >= SEUIL_COMPARAISON and len(anciens) >= 7

        total_recent = sum(n for _, n, _ in recents)
        rouges_recent = sum(r for _, _, r in recents)
        stats = {
            "current": window(d7, today),
            "jours_actifs": jours_actifs,
            "age_jours": (now - datetime.fromisoformat(str(jours[0][0])[:10]).date()).days,
            "mediane_recente": _mediane([n for _, n, _ in recents]),
            "part_rouges": (rouges_recent / total_recent) if total_recent else 0.0,
            "comparable": comparable,
            "top": conn.execute(
                "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
                "GROUP BY source ORDER BY n DESC, source LIMIT 3", (d7, today)).fetchall(),
            # Le volume et la valeur sont deux choses : Sploitus et BSI remplissent le rapport,
            # Zero Day Initiative, GitHub Advisory et le KEV fournissent l'essentiel des rouges.
            "cruciales": conn.execute(
                "SELECT source, COUNT(*) AS n FROM articles WHERE vu_le >= ? AND vu_le < ? "
                "AND score >= ? GROUP BY source ORDER BY n DESC, source LIMIT 3",
                (d7, today, CRITICAL_THRESHOLD)).fetchall(),
        }
        if comparable:
            total_ancien = sum(n for _, n, _ in anciens)
            rouges_ancien = sum(r for _, _, r in anciens)
            stats["mediane_ancienne"] = _mediane([n for _, n, _ in anciens])
            stats["part_rouges_ancienne"] = (rouges_ancien / total_ancien) if total_ancien else 0.0
        return stats
    except (sqlite3.Error, ValueError) as exc:
        log.warning("Statistics unavailable: %s", exc)
        return None


def trend_line(stats: dict) -> str:
    """Le niveau, et un ecart seulement s'il repose sur assez d'historique."""
    current = stats["current"]
    prefixe = (f"{current['articles']} items · 🔴 {current['critical']} · "
               f"🟠 {current['important']} · {current['cves']} new CVE")

    mediane = stats.get("mediane_recente") or 0
    if not stats.get("comparable"):
        # Un programme jeune doit dire sa jeunesse plutot que d'inventer une tendance.
        return (f"{prefixe} · {mediane:.0f} items/day (median) · "
                f"{stats.get('age_jours', stats['jours_actifs']) + 1} days of history, "
                f"no comparison yet")

    evolution = ""
    ancienne = stats.get("mediane_ancienne") or 0
    if ancienne:
        evolution = f" ({(mediane - ancienne) / ancienne * 100:+.0f} % vs previous 3 weeks)"
    part = stats.get("part_rouges") or 0
    part_avant = stats.get("part_rouges_ancienne") or 0
    composition = f" · 🔴 {100 * part:.0f} % of items"
    # Un ecart en points n'a pas besoin de denominateur : une base sans aucun rouge reste
    # une base, et passer de 0 % a 30 % est une information.
    if "part_rouges_ancienne" in stats:
        composition += f" ({100 * (part - part_avant):+.0f} points)"
    return f"{prefixe} · {mediane:.0f} items/day (median){evolution}{composition}"


def sources_line(stats: dict) -> str:
    """Qui fournit les alertes, et qui remplit le reste : deux lignes, pas une.

    Une seule ligne « most active sources » designait Sploitus, BSI et The Register, c'est-a-dire
    les plus bavards, en laissant croire que c'etaient les plus utiles. Zero Day Initiative,
    GitHub Advisory et CISA KEV, qui portent la moitie des rouges, n'y apparaissaient jamais.

    Le texte rendu n'est pas echappe : le rapport HTML l'echappe une fois a l'insertion, la
    sortie texte le garde tel quel. L'echapper ici le faisait echapper deux fois dans le
    rapport, et affichait « &amp; » a la place de « & » dans la sortie texte.
    """
    cruciales = ", ".join(f"{s} ({n})" for s, n in stats.get("cruciales") or [])
    prolifiques = ", ".join(f"{s} ({n})" for s, n in stats.get("top") or [])
    morceaux = []
    if cruciales:
        morceaux.append(f"Most critical sources: {cruciales}")
    if prolifiques:
        morceaux.append(f"Most prolific: {prolifiques}")
    return " · ".join(morceaux)


# --- Collecte ----------------------------------------------------------------
_local = threading.local()
#: Mesure passive du trafic HTTP. Aucun secret, chemin ou parametre d'URL n'est conserve.
HTTP_METRICS_FILE = "http_metrics.json"
HTTP_METRICS_MAX_PASSAGES = 720
_HTTP_METRIQUES: dict[str, dict] = {}
_HTTP_ENDPOINTS: dict[str, dict] = {}
_HTTP_ACTIFS: dict[str, int] = {}
_HTTP_METRIQUES_LOCK = threading.Lock()


def _http_metriques_reinitialiser() -> None:
    with _HTTP_METRIQUES_LOCK:
        _HTTP_METRIQUES.clear()
        _HTTP_ENDPOINTS.clear()
        _HTTP_ACTIFS.clear()


class _AdaptateurHTTPMesure(HTTPAdapter):
    """Adaptateur transparent qui mesure les requetes par hote.

    Le cache conditionnel et les plafonds par hote seront decides sur ces mesures. Ici on
    ne change ni les en-tetes, ni le streaming, ni les reprises.
    """

    def send(self, request, **kwargs):
        morceaux = urlsplit(request.url)
        hote = morceaux.hostname or "(sans hote)"
        # L'empreinte distingue les endpoints sans conserver chemin, requete ni secret.
        empreinte = hashlib.sha256(
            f"{request.method} {hote} {morceaux.path or '/'}".encode("utf-8")).hexdigest()[:16]
        vide = {"requetes": 0, "succes": 0, "redirections": 0, "client_erreurs": 0,
                "serveur_erreurs": 0, "non_modifiees_304": 0, "erreurs_reseau": 0,
                "etag": 0, "last_modified": 0, "octets_annonces": 0,
                "duree_ms": 0, "concurrence_max": 0}
        debut = time.perf_counter()
        illisible = False
        with _HTTP_METRIQUES_LOCK:
            _HTTP_ACTIFS[hote] = _HTTP_ACTIFS.get(hote, 0) + 1
            entree = _HTTP_METRIQUES.setdefault(hote, dict(vide))
            entree["concurrence_max"] = max(entree["concurrence_max"], _HTTP_ACTIFS[hote])
            detail = _HTTP_ENDPOINTS.setdefault(empreinte, {
                "hote": hote, "methode": request.method, **vide})

        def compter(code=0, erreur=False):
            duree = max(0, int((time.perf_counter() - debut) * 1000))
            for cible in (entree, detail):
                cible["requetes"] += 1
                cible["duree_ms"] += duree
                if erreur:
                    cible["erreurs_reseau"] += 1
                elif 200 <= code < 300:
                    cible["succes"] += 1
                elif 300 <= code < 400:
                    cible["redirections"] += 1
                elif 400 <= code < 500:
                    cible["client_erreurs"] += 1
                elif 500 <= code < 600:
                    cible["serveur_erreurs"] += 1
                if code == 304:
                    cible["non_modifiees_304"] += 1
        try:
            reponse = super().send(request, **kwargs)
        except Exception:
            with _HTTP_METRIQUES_LOCK:
                compter(erreur=True)
                _HTTP_ACTIFS[hote] = max(0, _HTTP_ACTIFS.get(hote, 1) - 1)
            raise
        with _HTTP_METRIQUES_LOCK:
            code = int(getattr(reponse, "status_code", 0) or 0)
            entetes = getattr(reponse, "headers", {}) or {}
            for cible in (entree, detail):
                if entetes.get("ETag"):
                    cible["etag"] += 1
                if entetes.get("Last-Modified"):
                    cible["last_modified"] += 1
                try:
                    cible["octets_annonces"] += max(0, int(entetes.get("Content-Length") or 0))
                except (TypeError, ValueError):
                    illisible = True
            compter(code)
            _HTTP_ACTIFS[hote] = max(0, _HTTP_ACTIFS.get(hote, 1) - 1)
        if illisible:
            log.debug("Metriques HTTP : Content-Length illisible ignore")
        return reponse


def _enregistrer_metriques_http() -> None:
    """Ajoute le passage courant a l'historique borne des mesures, sans texte de requete."""
    if not _HTTP_METRIQUES:
        return
    chemin = Path(HTTP_METRICS_FILE)
    try:
        donnees = json.loads(chemin.read_text(encoding="utf-8"))
        if not isinstance(donnees, dict) or donnees.get("version") != 1:
            donnees = {"version": 1, "passages": []}
    except (OSError, ValueError):
        donnees = {"version": 1, "passages": []}
    passages = donnees.get("passages")
    if not isinstance(passages, list):
        passages = []
    with _HTTP_METRIQUES_LOCK:
        copie = {hote: dict(valeurs) for hote, valeurs in _HTTP_METRIQUES.items()}
        endpoints = {cle: dict(valeurs) for cle, valeurs in _HTTP_ENDPOINTS.items()}
    passages.append({"run_id": str(_EVENEMENT_RUN.get("started_at") or ""),
                     "mode": str(_EVENEMENT_RUN.get("mode") or ""), "hotes": copie,
                     "endpoints": endpoints})
    donnees["passages"] = passages[-HTTP_METRICS_MAX_PASSAGES:]
    _write_json_atomic(chemin, donnees)


def historique_metriques_http(limite: int = 720) -> list[dict]:
    """Relit les passages mesures, du plus recent au plus ancien."""
    try:
        donnees = json.loads(Path(HTTP_METRICS_FILE).read_text(encoding="utf-8"))
        passages = donnees.get("passages") if isinstance(donnees, dict) else None
        return list(reversed(passages[-max(1, int(limite)):])) if isinstance(passages, list) else []
    except (OSError, ValueError, TypeError):
        return []


def entetes_conditionnels(entree: dict) -> dict[str, str]:
    """En-tetes de revalidation pour une entree de cache deja validee."""
    entetes = {}
    if entree.get("etag"):
        entetes["If-None-Match"] = str(entree["etag"])
    if entree.get("last_modified"):
        entetes["If-Modified-Since"] = str(entree["last_modified"])
    return entetes


def cache_conditionnel_acceptable(methode: str, reponse, corps: bytes,
                                  *, taille_max: int = 2_000_000) -> bool:
    """Vrai seulement pour une reponse publique revalidable et bornee.

    Le branchment reste a faire : cette fonction est le garde de surete du futur cache.
    Elle refuse notamment erreurs, redirections, no-store et reponses trop grosses.
    """
    if methode.upper() != "GET" or int(getattr(reponse, "status_code", 0) or 0) != 200:
        return False
    entetes = getattr(reponse, "headers", {}) or {}
    controle = str(entetes.get("Cache-Control") or "").lower()
    if ("no-store" in controle or "private" in controle
            or entetes.get("Vary") == "*"):
        return False
    if not (entetes.get("ETag") or entetes.get("Last-Modified")):
        return False
    return isinstance(corps, bytes) and len(corps) <= max(0, int(taille_max))


class _RetryAvecGigue(Retry):
    """Retry urllib3 qui honore un Retry-After court, avec une gigue et une trace par source."""

    def sleep(self, response=None) -> None:
        if (self.respect_retry_after_header and response is not None):
            delai = self.get_retry_after(response)
            if delai is not None and delai > 0:
                attente = min(float(delai), float(RETRY_AFTER_MAX))
                attente += random.uniform(0.0, RETRY_GIGUE_MAX)
                _local.retry_after_s = attente
                _local.next_attempt_at = (
                    datetime.now(timezone.utc) + timedelta(seconds=attente)
                ).isoformat()
                time.sleep(attente)
                return
        super().sleep(response)


def _hote_agent_declare(hote: str) -> bool:
    """Vrai si cet hôte exige un agent qui se déclare — lui ou l'un de ses sous-domaines.

    Comparaison sur des étiquettes entières : `sec.gov` couvre `www.sec.gov` et `efts.sec.gov`,
    pas `notsec.gov.example`. Un hôte vide ne déclenche rien.
    """
    hote = (hote or "").strip().lower().rstrip(".")
    return any(hote == racine or hote.endswith("." + racine)
               for racine in HOTES_AGENT_DECLARE)


def contact_declare() -> str | None:
    """Le contact que l'agent peut déclarer, ou None : jamais une adresse inventée.

    `EMAIL_USER` est déjà remis au moteur par le lanceur (tube du processus enfant, puis
    environnement en CI) : déclarer cette adresse n'ajoute aucune saisie et ne met aucune
    donnée personnelle dans un fichier suivi. Une valeur vide, une URL ou une chaîne qui n'est
    pas une adresse sont écartées : un agent qui déclare n'importe quoi est refusé, donc
    autant ne rien déclarer et le dire.
    """
    brut = _secret("EMAIL_USER").strip()
    return brut if _RE_CONTACT_AGENT.fullmatch(brut) else None


#: Nom du logiciel dans l'agent déclaré ; séparé pour pouvoir le citer sans le contact.
AGENT_PRODUIT = "SecDailyBrief"


def agent_declare() -> str | None:
    """`SecDailyBrief/1.0 (adresse)` : le nom du logiciel et un contact, et rien d'autre.

    Aucune URL dans cet agent : la forme recommandée par la RFC 9110 (`(+https://…)`) est
    précisément celle que la SEC refuse. Sans contact vérifiable, None — le moteur journalise
    alors l'absence au lieu d'essayer un second agent.
    """
    contact = contact_declare()
    if not contact:
        return None
    return f"{AGENT_PRODUIT}/{AGENT_DECLARE_VERSION} ({contact})"


def _entetes_agent_declare(url: str, accept: str | None = None) -> dict[str, str] | None:
    """En-têtes à envoyer à cette URL si son hôte exige une déclaration, sinon None.

    Les autres hôtes ne voient rien changer : l'identité envoyée aux flux RSS reste celle de
    `create_session()`, et la SEC est le seul service à recevoir un agent qui se nomme.
    `accept` permet au collecteur EDGAR de demander du JSON sous le même agent déclaré.
    """
    if not _hote_agent_declare(urlsplit(url).hostname or ""):
        return None
    agent = agent_declare()
    if agent is None:
        return {"Accept": accept or _FEED_ACCEPT}
    return {"Accept": accept or _FEED_ACCEPT, "User-Agent": agent}


def create_session() -> requests.Session:
    session = requests.Session()
    retry = _RetryAvecGigue(
        total=3,
        backoff_factor=1,
        status_forcelist=(429, 500, 502, 503, 504),
        # Un serveur peut renvoyer Retry-After: 3600 : dix secondes au plus, plus la gigue.
        respect_retry_after_header=True,
        retry_after_max=RETRY_AFTER_MAX,
        backoff_jitter=RETRY_GIGUE_MAX,
    )
    session.mount("https://", _AdaptateurHTTPMesure(max_retries=retry))
    session.mount("http://", _AdaptateurHTTPMesure(max_retries=retry))
    # Certains pare-feux refusent un client qui n'annonce pas de langue ; c'est sans risque ici.
    session.headers.update({"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.9,fr;q=0.6"})
    return session


def thread_session() -> requests.Session:
    """Une session par thread : requests ne garantit pas le partage d'une Session."""
    session = getattr(_local, "session", None)
    if session is None:
        session = _local.session = create_session()
    return session


def _compter_octets(nombre: int) -> None:
    """Ajoute au compteur de la source en cours, s'il y en a une sur ce fil."""
    if hasattr(_local, "octets_source"):
        _local.octets_source += max(0, int(nombre))


def analyse_badges(text: str, countries: tuple[str, ...] = ()) -> str:
    """Drapeaux des pays cités, puis les marqueurs de nature (cible, campagne, menace, acteur)."""
    badges = [COUNTRIES[code]["flag"] for code in countries[:MAX_COUNTRY_FLAGS] if code in COUNTRIES]
    if detect_stack(text):
        badges.append("🧰")
    if RE_TARGETS.search(text):
        badges.append("🎯")
    if _positive(RE_CAMPAIGN, text):
        badges.append("⚡")
    if _positive(RE_THREATS, text):
        badges.append("💥")
    if RE_ACTORS.search(text):
        badges.append("🕵️")
    return " ".join(badges)


_URL_CITEE = re.compile(r"https?://([^\s/'\"),\]]+)", re.IGNORECASE)


def _hotes_cites(texte: str) -> list[str]:
    """Hôtes des URL citées dans un message d'erreur, jamais une sous-chaîne cherchée à l'œil.

    `requests` écrit « 403 Client Error: Forbidden for url: https://www.sec.gov/… », d'autres
    bibliothèques seulement « HTTP 403 ». Chercher « sec.gov » dans la phrase classerait aussi
    `https://notsec.gov.example/x` comme un refus de la SEC : l'hôte est donc extrait des URL
    citées, puis comparé étiquette par étiquette par `_hote_agent_declare`.
    """
    hotes = []
    for brut in _URL_CITEE.findall(texte or ""):
        hote = urlsplit("//" + brut).hostname or ""
        if hote:
            hotes.append(hote)
    return hotes


def _raison_courte(exc: Exception) -> str:
    """Raison lisible d'un échec de source, pour la ligne « sources en erreur » du courriel.

    Le rapport affichait l'exception complète — « HTTPSConnectionPool(host='sploitus.com',
    port=443): Max retries exceeded … Read timed out. (read timeout=15) » — illisible dans un
    mail et sans utilité pour qui le lit. Le détail complet reste dans le journal.
    """
    nom = type(exc).__name__
    texte = str(exc)
    if isinstance(exc, BudgetCollecteEpulse):
        return "budget de collecte epuise"
    # Un même code peut s'écrire « HTTP 403 », « status code 403 » ou « 403 Client Error:
    # Forbidden for url: … ». Les deux formes sont donc lues avant de décider.
    trouve = (re.search(r"(?:too many|status code|HTTP)\s*(\d{3})", texte, re.IGNORECASE)
              or re.search(r"\b(4\d\d|5\d\d)\b", texte))
    if trouve:
        code = trouve.group(1)
        # Un 403 de la SEC n'est pas une panne réseau, c'est une déclaration manquante ou
        # refusée : le compter comme une « reprise » ferait chercher au mauvais endroit.
        # Mesuré : l'agent de navigateur imité et l'URL du projet sont refusés ; seul
        # « nom du logiciel + contact » passe.
        if code == "403" and any(_hote_agent_declare(h) for h in _hotes_cites(texte)):
            return ("403 SEC : outil non déclaré" if contact_declare() is None
                    else "403 SEC : agent déclaré refusé")
        return f"HTTP {code}"
    if "Timeout" in nom or "timed out" in texte:
        return "délai dépassé"
    if "SSLError" in nom or "certificate" in texte:
        return "certificat TLS refusé"
    if "ConnectionError" in nom or "Max retries" in texte:
        return "injoignable"
    if "TooManyRedirects" in nom:
        return "redirections en boucle"
    if isinstance(exc, (ValueError, json.JSONDecodeError)):
        return "flux illisible"
    return nom


def lire_borne(reponse, plafond: int | None = None, delai: float | None = None) -> bytes:
    """Corps d'une reponse, borne en taille et en duree ; refuse au-dela du plafond.

    `r.content` charge tout en memoire : un flux hostile, ou un export qui grossit, faisait
    monter le processus a plusieurs Go sans nommer la source fautive. La lecture se fait par
    morceaux et s'arrete au plafond ; un `Content-Length` deja trop grand est refuse avant.
    `delai` borne la duree totale : un serveur qui distille ne tient pas la requete ouverte.
    Une lecture bloquee dans `iter_content` n'est preemptee qu'au delai de la session
    (15 s) : le depassement est borne par `budget` plus ce delai (M-101).
    """
    plafond = TAILLE_MAX_REPONSE if plafond is None else plafond
    budget = DELAI_TOTAL_REPONSE if delai is None else delai
    echeance = time.monotonic() + budget
    entetes = getattr(reponse, "headers", None) or {}
    annonce = str(entetes.get("Content-Length") or "").strip()
    if annonce.isdigit() and int(annonce) > plafond:
        raise ValueError(f"reponse annoncee trop volumineuse ({annonce} octets)")
    morceaux = []
    taille = 0
    for morceau in reponse.iter_content(chunk_size=64 * 1024):
        if time.monotonic() > echeance:
            # requests.Timeout est une RequestException : la couche de collecte la traduit
            # deja en « delai depasse ».
            raise requests.Timeout(f"corps trop lent (> {budget} s)")
        if not morceau:
            continue
        taille += len(morceau)
        if taille > plafond:
            raise ValueError(f"reponse trop volumineuse (> {plafond} octets)")
        morceaux.append(morceau)
        _compter_octets(len(morceau))
    return b"".join(morceaux)


def _lire_borne_ferme(reponse, plafond: int | None = None, delai: float | None = None) -> bytes:
    """`lire_borne`, puis ferme la réponse — même quand le plafond est dépassé."""
    try:
        return lire_borne(reponse, plafond, delai)
    finally:
        reponse.close()


def _debut_borne(reponse, limite: int = 160) -> str:
    """Premiers octets d'une réponse en flux, sans charger le corps, puis ferme.

    `r.text` lit tout `content` avant la troncature : un 403 volumineux (proxy, TLS
    inspecté, service hostile) chargeait le corps entier pour n'en garder que 160 octets.
    """
    morceaux: list[bytes] = []
    taille = 0
    try:
        for morceau in reponse.iter_content(limite):
            morceaux.append(morceau)
            taille += len(morceau)
            _compter_octets(len(morceau))
            if taille >= limite:
                break
    except (requests.RequestException, OSError):
        pass  # le motif est un confort : une lecture abimee ne change pas le verdict
    finally:
        reponse.close()
    return b"".join(morceaux)[:limite].decode("utf-8", "replace")


def _verifier(reponse) -> None:
    """`raise_for_status`, mais ferme la réponse en cas d'erreur HTTP.

    Avec `stream=True`, une réponse dont on ne lit pas le corps garde sa connexion : le
    chemin nominal du repli 403 en laissait une par tentative, et chaque 429/5xx aussi.
    """
    try:
        reponse.raise_for_status()
    except BaseException:
        reponse.close()
        raise


def decompresser_borne(donnees: bytes, plafond: int | None = None) -> bytes:
    """Décompression gzip bornée : un fichier piégé peut rendre plusieurs Go."""
    plafond = TAILLE_MAX_REPONSE if plafond is None else plafond
    flux = zlib.decompressobj(16 + zlib.MAX_WBITS)
    sortie = flux.decompress(donnees, plafond)
    if flux.unconsumed_tail or not flux.eof:
        raise ValueError(f"flux gzip interrompu ou trop volumineux (> {plafond} octets)")
    return sortie


def _valeur_cvss(brut) -> float | None:
    """Score CVSS d'un champ JSON, ou None : un type inattendu ne doit pas perdre la source."""
    if isinstance(brut, dict):
        brut = brut.get("score")
    if brut is None or isinstance(brut, bool):
        return None
    try:
        return float(brut)
    except (TypeError, ValueError):
        return None


def _cvss_du_cve(cve: dict) -> tuple[float | None, str]:
    """(score CVSS, gravite du fournisseur) depuis les metriques d'une fiche NVD."""
    for cle in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for metrique in cve.get("metrics", {}).get(cle) or []:
            if not isinstance(metrique, dict):
                continue
            donnees = metrique.get("cvssData") or {}
            score = _valeur_cvss(donnees.get("baseScore"))
            if score is not None:
                return score, str(donnees.get("baseSeverity") or "").lower()
    return None, ""


def _corps_borne(reponse, plafond: int | None = None) -> bytes:
    """Corps lu sous le plafond, connexion fermée, rendu en octets.

    Avant, la fonction posait le corps dans `reponse._content` et `_content_consumed` pour
    faire croire à `requests` que la réponse était déjà lue : deux attributs privés, qu'une
    version future de `requests` peut renommer ou réinterpréter — le flux serait alors déclaré
    illisible sans que la copie vendorisée du moteur change. Les appelants lisent les octets.
    `plafond` permet a une source legitime de dire son propre plafond (Elastic publie un flux
    de 9 Mo) sans relever celui des autres.
    """
    return _lire_borne_ferme(reponse, plafond)


def _json_borne(reponse):
    """Corps JSON lu sous le plafond, puis fermé."""
    return json.loads(_corps_borne(reponse))


@dataclass(frozen=True)
class CorpsLu:
    """Corps d'une reponse lu sous plafond, et l'URL finale suivie par `requests`.

    Le corps voyage en octets, hors de `response._content` : aucun appelant ne depend plus
    d'un attribut prive de `requests`, et `_redirect_target` garde l'URL effective a lire.
    """
    url: str
    donnees: bytes


def _decoder_texte(donnees: bytes, encodage: str | None) -> str:
    """Decode une page : l'encodage annonce, sinon UTF-8, sinon cp1252.

    `requests` choisissait `apparent_encoding` (devine sur le corps) quand l'en-tete ne disait
    rien. Le corps est ici lu en flux borne, donc on essaie dans l'ordre : une page latine sans
    en-tete garde ses accents, et ses liens de decouverte restent lisibles.
    """
    for codec in (encodage or "utf-8", "utf-8", "cp1252"):
        try:
            return donnees.decode(codec)
        except (LookupError, UnicodeDecodeError):
            continue
    return donnees.decode("utf-8", "replace")


def _essai_declare(session, url: str, entetes: dict[str, str], plafond: int | None):
    """Un seul GET sous les en-têtes donnés, corps borné, puis fermé. Aucun repli.

    Le repli d'agent appartient aux hôtes ordinaires : sur un hôte qui exige une déclaration,
    une seconde tentative sous un autre nom est refusée d'avance et ne servirait qu'à doubler
    les requêtes.
    """
    reponse = _get_publique(session, url, timeout=TIMEOUT, stream=True, headers=entetes)
    _verifier(reponse)
    return CorpsLu(str(getattr(reponse, "url", "") or ""), _corps_borne(reponse, plafond))


def fetch_feed(session: requests.Session, url: str, reader_only: bool = False,
               plafond: int | None = None):
    """Récupère un flux borné, avec une seconde tentative sous un agent de lecteur.

    L'en-tête Accept reste local à cet appel pour ne pas modifier les réponses JSON (NVD, KEV,
    GitHub). Certains sites refusent un client qui se déclare navigateur sans en être un : ils
    répondent 403 ou coupent la connexion, mais acceptent un agent honnête. C'est la seule
    différence qui débloque Schneier, NVISO et Hackmageddon.

    `reader_only` saute la première tentative : utile quand elle a déjà rendu du HTML au lieu
    d'un flux, cas où aucune exception n'est levée et où le repli ne se déclencherait pas.

    `plafond` est le plafond de lecture de cette source ; None garde `TAILLE_MAX_REPONSE`.

    Un hôte de `HOTES_AGENT_DECLARE` fait exception : il reçoit un seul essai, sous l'agent
    qui se nomme (`agent_declare()`), et aucun repli. Mesuré le 1er janvier 2027 : la SEC
    refuse l'agent de lecteur autant que le navigateur imité, donc les deux replis ne
    faisaient que doubler les requêtes en retardant le diagnostic. `reader_only` y est sans
    effet : l'agent envoyé reste celui qui se déclare.
    """
    entetes_declares = _entetes_agent_declare(url)
    if entetes_declares is not None:
        if "User-Agent" not in entetes_declares:
            log.warning("%s: aucun contact à déclarer (EMAIL_USER absent) ; cet hôte refuse "
                        "les outils non déclarés et répondra probablement 403",
                        urlsplit(url).hostname or url)
        return _essai_declare(session, url, entetes_declares, plafond)
    if reader_only:
        response = _get_publique(
            session, url, timeout=TIMEOUT, stream=True,
            headers={"Accept": _FEED_ACCEPT, "User-Agent": FEED_READER_UA})
        _verifier(response)
        return CorpsLu(str(getattr(response, "url", "") or ""),
                       _corps_borne(response, plafond))

    def _essai(entetes):
        reponse = _get_publique(session, url, timeout=TIMEOUT, stream=True,
                                headers=entetes)
        _verifier(reponse)
        return CorpsLu(str(getattr(reponse, "url", "") or ""),
                       _corps_borne(reponse, plafond))

    try:
        return _essai({"Accept": _FEED_ACCEPT})
    except requests.RequestException as exc:
        code = getattr(getattr(exc, "response", None), "status_code", None)
        if code in _PAS_DE_REPLI:
            raise
        premiere = exc
    # Deux replis successifs : un agent de lecteur, puis aucune compression.
    # Hackmageddon coupe la connexion quand on accepte gzip, et repond sans broncher quand
    # on demande identity : le flux compresse est casse chez son hebergeur, pas chez nous.
    for entetes in ({"Accept": _FEED_ACCEPT, "User-Agent": FEED_READER_UA},
                    {"Accept": _FEED_ACCEPT, "User-Agent": FEED_READER_UA,
                     "Accept-Encoding": "identity"}):
        try:
            return _essai(entetes)
        except requests.RequestException as exc:
            code = getattr(getattr(exc, "response", None), "status_code", None)
            if code in _PAS_DE_REPLI:
                raise
            continue
    raise premiere


FEED_GUESS_PATHS = ("/feed/", "/feed", "/rss", "/rss.xml", "/feed.xml", "/atom.xml",
                    "/index.xml", "/feeds/posts/default")


def discover_feed(session: requests.Session, url: str) -> str | None:
    """Cherche l'adresse actuelle d'un flux dont l'URL configurée ne répond plus.

    Deux pistes, dans cet ordre : ce que la page d'accueil déclare en `<link rel="alternate">`,
    puis les chemins convenus. Chaque candidat est réellement parsé — un flux qui ne rend pas
    au moins trois entrées n'est pas une trouvaille, c'est une page d'erreur bien habillée.
    """
    parties = urlsplit(url)
    base = f"{parties.scheme}://{parties.netloc}"
    candidats: list[str] = []

    # La page d'accueil : deux agents, car plusieurs sites refusent celui qui se dit navigateur.
    page = None
    page_url = ""
    page_encodage = "utf-8"
    for entetes in ({"Accept": "text/html,*/*;q=0.8"},
                    {"Accept": "text/html,*/*;q=0.8", "User-Agent": FEED_READER_UA}):
        try:
            reponse_page = _get_publique(session, base + "/", timeout=15,
                                         headers=entetes, stream=True)
            if reponse_page.ok:
                page_url = str(getattr(reponse_page, "url", "") or base + "/")
                # `requests` decode `.text` avec l'encodage annonce : on garde le meme choix.
                page_encodage = getattr(reponse_page, "encoding", None) or "utf-8"
                page = _corps_borne(reponse_page)
                break
            reponse_page.close()
        except (requests.RequestException, ValueError, OSError):
            continue
    if page is not None:
        try:
            texte = _decoder_texte(page, page_encodage)
            # follow_redirects déjà appliqué par requests : une page d'accueil déplacée chez un
            # autre domaine nous donne directement la bonne base de résolution.
            base = f"{urlsplit(page_url).scheme}://{urlsplit(page_url).netloc}"
            # Une page compromise peut lister des milliers de liens : la decouverte garde
            # le plafond que se fixait deja la seconde boucle (8 candidats lus dans la page).
            for m in re.finditer(
                    r'<link[^>]+type="application/(?:rss|atom)\+xml"[^>]+href="([^"]+)"',
                    texte, re.I):
                if len(candidats) >= 8:
                    break
                candidats.append(urljoin(base, m.group(1)))
            for m in re.finditer(r'href="([^"]*(?:/feed|/rss|\.xml)[^"]*)"', texte, re.I):
                if len(candidats) >= 8:
                    break
                candidats.append(urljoin(base, m.group(1)))
        except (AttributeError, ValueError):
            pass  # URL non analysable dans la page : le candidat est simplement omis

    candidats += [base + chemin for chemin in FEED_GUESS_PATHS]

    deja_vus = {url}
    for candidat in candidats:
        if candidat in deja_vus or not _url_publique(
                candidat, proxy_autorise=_proxy_actif(session, candidat)):
            continue
        deja_vus.add(candidat)
        try:
            reponse = fetch_feed(session, candidat)   # bénéficie du repli d'agent
            flux = feedparser.parse(reponse.donnees)
        except (requests.RequestException, ValueError, AttributeError, OSError):
            continue
        if len(flux.entries) >= 3:
            return candidat
    return None


def _redirect_target(source: dict, response) -> str | None:
    """URL finale si le flux a changé d'adresse, None sinon.

    requests suit les redirections sans rien dire : un flux qui déménage se contente de
    répondre depuis sa nouvelle adresse et personne ne s'en aperçoit. On compare donc le
    domaine et le chemin effectifs à ceux demandés.
    """
    origine = source.get("url") or ""
    finale = getattr(response, "url", "") or ""
    if not finale or finale == origine:
        return None
    demande, obtenu = urlsplit(origine), urlsplit(finale)
    # L'hote seul, sans le port : « https://exemple.test:443/feed » et « https://exemple.test/feed »
    # sont la meme adresse. Comparer le netloc faisait signaler AttackIQ comme deplace a chaque
    # passage, et aucune correction d'URL n'aurait pu l'eteindre.
    domaine = lambda u: (u.hostname or "").lower().removeprefix("www.")
    if domaine(demande) != domaine(obtenu):
        return finale
    if demande.path.rstrip("/") != obtenu.path.rstrip("/"):
        return finale
    return None


def _titre_anglais(entry) -> str | None:
    """Titre anglais porté dans la description, pour les flux qui en publient un.

    INCIBE-CERT (Espagne) titre en espagnol mais place, dans la description, un champ
    « field--name-title » qui contient le même titre en anglais. L'extraire vaut mieux que le
    traduire : la formule espagnole intercale sa grammaire entre les mots et aucun remplacement
    de locutions ne la remet dans l'ordre anglais.
    """
    brut = html.unescape(str(entry.get("description") or entry.get("summary") or ""))
    trouve = re.search(r"field--name-title[^>]*>(.*?)</span>", brut, re.S)
    if not trouve:
        return None
    titre = _sans_balises(trouve.group(1))
    titre = re.sub(r"\s+", " ", titre).strip()
    return titre or None


def _entry_date(entry) -> datetime | None:
    """Date d'une entrée, avec repli sur les formats non conformes.

    Certains flux omettent le fuseau horaire — « Wed, 18 Nov 2026 14:30:33 » — ce que la norme
    exige : feedparser rejette alors la date et l'entrée est ignorée en silence. C'est ainsi que
    Group-IB publiait 373 articles que le bot n'a jamais vus.
    """
    brut = (entry.get("published_parsed") or entry.get("updated_parsed")
            or entry.get("created_parsed"))
    if brut:
        try:
            return datetime(*brut[:6], tzinfo=timezone.utc)
        except (TypeError, ValueError):
            pass
    for cle in ("published", "updated", "created"):
        texte = str(entry.get(cle) or "").strip()
        if not texte:
            continue
        for modele in ("%a, %d %b %Y %H:%M:%S", "%a, %d %b %Y %H:%M",
                       "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(texte[:25], modele).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


_RE_INCIDENT_OFFICIEL = re.compile(
    r"\b(?:"
    r"unauthori[sz]ed\s+(?:exfiltration|access|disclosure)|"
    r"exfiltrat(?:ion|ed)|"
    r"(?:data|code|source|model)\s+exfiltration|"
    r"exfiltration\s+of\s+(?:code|data|source|model)|"
    r"compromis(?:e|ed)\s+(?:account|credentials?|environment|systems?|data)|"
    r"security\s+incident\s+(?:at|affecting|involving)\s+"
    r"(?:us|our\s+(?:company|systems|environment|data))|"
    r"ransomware\s+(?:attack|incident)\s+(?:at|against|affecting|on)\s+"
    r"(?:us|our\s+(?:company|systems|environment|data))|"
    r"(?:we\s+(?:have\s+|has\s+)?|we['’]ve\s+)(?:experienced|suffered)\s+"
    r"(?:an?\s+)?(?:(?:major|serious|significant|critical|severe|recent|"
    r"possible|potential)\s+)?(?:security\s+incident|cyber\s?attack|ransomware|"
    r"intrusion|breach|exfiltration)|"
    r"(?:we\s+(?:have\s+|has\s+)?|we['’]ve\s+)(?:detected|identified|discovered|"
    r"confirmed)\s+(?:an?\s+)?(?:(?:major|serious|significant|critical|severe|"
    r"recent|possible|potential)\s+)?(?:unauthori[sz]ed|security\s+incident|"
    r"cyber\s?attack|intrusion|breach|exfiltration)|"
    r"(?:we\s+(?:are\s+|have\s+been\s+)?|we['’]ve\s+(?:been\s+)?)investigating\s+(?:an?\s+)?"
    r"(?:(?:major|serious|significant|critical|severe|recent|possible|potential)\s+)?"
    r"(?:unauthori[sz]ed|security\s+incident|cyber\s?attack|ransomware|intrusion|"
    r"breach|exfiltration)|"
    r"stolen\s+(?:code|data|source|model|credentials?)|"
    r"theft\s+of\s+(?:code|data|source|model)|"
    r"attacker\s+(?:accessed|obtained|stole)"
    r")",
    re.IGNORECASE,
)


# Un titre de conseil, de formation ou de recherche n'annonce pas un incident subi par
# l'editeur, meme s'il contient « unauthorized access » ou « exfiltration ».
_RE_CONSEIL_INCIDENT = re.compile(
    r"\b(?:how[-\s]+to|prevent(?:ing|ion)?|protect(?:ing|ion)?|mitigat(?:e|ing|ion)?|"
    r"best\s+practices?|tips?|guides?|guidance|playbooks?|checklists?|steps?\s+to|"
    r"lessons?|webinars?|podcasts?|trainings?|awareness|what\s+to\s+do|"
    r"defend(?:ing)?\s+against|stay(?:ing)?\s+safe|security\s+advice)\b",
    re.IGNORECASE,
)

#: Noms sous lesquels un editeur peut designer sa propre organisation dans un titre.
_VENDEURS_OFFICIELS = {
    "Google Security Blog": ("google",),
    "Microsoft Security": ("microsoft",),
    "AWS Security Blog": ("aws", "amazon"),
    "Apple Security Research": ("apple",),
    "OpenAI News": ("openai",),
}


def _est_divulgation_incident_officielle(source: str, titre: str, resume: str) -> bool:
    """Vrai pour un billet officiel qui annonce un incident subi par son editeur."""
    if source not in OFFICIAL_INCIDENT_SOURCES:
        return False
    if source == "SEC EDGAR 8-K (Item 1.05)":
        texte = " ".join(f"{titre} {resume}".split())
        bornes = [borne.end() for borne in re.finditer(r"[.!?;](?!\d)", texte)]

        def borne(trouve: re.Match) -> tuple[int, int]:
            debut = max([b for b in bornes if b <= trouve.start()], default=0)
            fin = min([b for b in bornes if b > trouve.start()], default=len(texte))
            return debut, fin

        def nie(trouve: re.Match) -> bool:
            debut, fin = borne(trouve)
            avant = texte[max(debut, trouve.start() - 25):trouve.start()]
            apres = texte[trouve.end():min(fin, trouve.end() + 30)]
            if re.search(r"\b(?:no|not|non|without|never)", avant, re.IGNORECASE):
                return True
            return bool(re.search(
                r"\bnot\s+(?:identified|reported|confirmed|detected|occurred|occur|"
                r"material|filed|present|applicable)\b",
                apres, re.IGNORECASE))

        incidents = list(re.finditer(
            r"\bmaterial cybersecurity incident\b", texte, re.IGNORECASE))
        for trouve in incidents:
            if not nie(trouve):
                return True
        for trouve in re.finditer(r"\bitems?\s+1\.05\b", texte, re.IGNORECASE):
            debut, fin = borne(trouve)
            if nie(trouve):
                continue
            if any(debut <= incident.start() < fin and nie(incident)
                   for incident in incidents):
                continue
            return True
        return False
    if _RE_CONSEIL_INCIDENT.search(titre):
        return False
    texte = f"{titre} {resume}"
    if _RE_INCIDENT_OFFICIEL.search(texte):
        return True
    vendeurs = _VENDEURS_OFFICIELS.get(source)
    if vendeurs:
        noms = "|".join(re.escape(nom) for nom in vendeurs)
        return bool(re.search(
            rf"\b(?:security\s+incident|cyber\s?attack|ransomware\s+(?:attack|incident)|"
            rf"breach|intrusion)\s+(?:at|against|affecting|in|involving|on)\s+"
            rf"(?:the\s+)?(?:{noms})\b(?!['’]s\b)"
            rf"(?!\s+(?:partners?|providers?|vendors?|customers?|clients?|suppliers?|"
            rf"third[-\s]?part(?:y|ies))\b)",
            texte, re.IGNORECASE))
    return False


def collect_rss(session: requests.Session, source: dict, since: datetime,
                seen: set[str]) -> tuple[list[Article], str | None]:
    """Retourne (articles, erreur_ou_None)."""
    plafond = source.get("taille_max")
    urls = [source["url"]]
    url_secours = source.get("url_secours")
    if isinstance(url_secours, str) and url_secours and url_secours not in urls:
        urls.append(url_secours)
    feed = None
    response_retenue = None
    url_retenue = source["url"]
    echecs: list[tuple[str, str]] = []
    for position, url_essayee in enumerate(urls):
        try:
            response = fetch_feed(session, url_essayee, plafond=plafond)
        except (requests.RequestException, ValueError) as exc:
            if isinstance(exc, AdresseRefusee):
                raison = "adresse non publique"
            elif isinstance(exc, ValueError):
                raison = "flux trop volumineux"
            else:
                raison = _raison_courte(exc)
            echecs.append((url_essayee, raison))
            if position + 1 < len(urls):
                log.warning("%s: %s ; essai du flux de secours officiel",
                            source["name"], raison)
            else:
                log.warning("%s: %s", source["name"], exc)
            continue
        if position == 0:
            deplace = _redirect_target(source, response)
            if deplace:
                SOURCE_MOVED[source["name"]] = deplace
                log.warning("%s: flux déplacé vers %s", source["name"], deplace)
        try:
            candidat = feedparser.parse(response.donnees)
        except Exception as exc:  # noqa: BLE001 - un flux exotique ne doit pas tuer la source
            log.warning("%s: unreadable feed (%s)", source["name"], exc)
            echecs.append((url_essayee, f"unreadable feed ({type(exc).__name__})"))
            continue
        if not candidat.entries:
            # Aucune entrée : soit une page anti-robot servie au client qui se dit navigateur,
            # soit un flux réellement vide. feedparser ne marque pas toujours `bozo` sur du
            # HTML, donc on retente avec l'agent de lecteur dès qu'il n'y a rien, avant de
            # conclure. Le lecteur retente l'URL qui vient d'être essayée (pas toujours la
            # principale), et un flux de secours est également tenté si elle échoue.
            try:
                seconde = fetch_feed(session, url_essayee, reader_only=True, plafond=plafond)
                feed_lecteur = feedparser.parse(seconde.donnees)
            except Exception:  # noqa: BLE001 - un repli qui échoue ne doit pas tuer la source
                feed_lecteur = None
            if feed_lecteur is not None and feed_lecteur.entries:
                log.info("%s: flux lisible avec l'agent de lecteur", source["name"])
                candidat = feed_lecteur
                response = seconde
            elif candidat.bozo or not candidat.get("version"):
                # Pas de `version` = le contenu n'était pas un flux du tout (page HTML). Un flux
                # réellement vide, lui, déclare sa version : il ne doit pas être en erreur.
                log.warning("%s: unreadable feed (no entries, bozo=%s, version=%r)",
                            source["name"], candidat.bozo, candidat.get("version"))
                echecs.append((url_essayee, "unreadable feed"))
                continue
        feed = candidat
        response_retenue = response
        url_retenue = url_essayee
        if position:
            log.info("%s: flux officiel de secours utilise", source["name"])
        break
    if feed is None:
        if len(echecs) == 1:
            detail = echecs[0][1]
        else:
            detail = " ; ".join(
                f"{'principal' if i == 0 else 'secours'} ({url}): {raison}"
                for i, (url, raison) in enumerate(echecs))
        return [], f"{source['name']}: {detail}"
    _noter_fraicheur(source["name"], feed.entries)

    # Les liens relatifs se résolvent contre l'URL qui a réellement servi le flux (une
    # redirection ou le flux officiel de secours), pas toujours la principale.
    base_liens = str(getattr(response_retenue, "url", "") or url_retenue)
    articles = []
    filtered = source.get("filter", False)
    skipped = 0
    for entry in feed.entries:
        date = _entry_date(entry)
        datee_a_l_arrivee = False
        if date is None:
            if not source.get("sans_date"):
                continue
            # Certains flux ne portent aucune date (SK-CERT) : les ignorer reviendrait à ne
            # jamais les lire. On les date à l'arrivée ; la déduplication par lien empêche de
            # republier les mêmes entrées, et ces flux tiennent en une dizaine d'éléments.
            date = datetime.now(timezone.utc)
            datee_a_l_arrivee = True
        if date < since:
            continue
        # Un article sans lien n'a pas de page à ouvrir : ne pas utiliser l'URL du flux.
        raw_link = (entry.get("link") or "").strip()
        if not raw_link:
            continue
        link = urljoin(base_liens, raw_link)
        if not link.startswith(("http://", "https://")):
            continue  # refuse javascript:, data:, etc. : le lien finit dans un href du mail
        if (datee_a_l_arrivee or not IGNORE_SEEN) and link in seen:
            continue
        titre = (entry.get("title") or "").strip()
        if not titre:
            # Mastodon n'expose aucun titre : sans ce repli, ses billets arrivent en
            # « Untitled item », illisibles et pourtant comptés dans le volume.
            texte = str(entry.get("summary") or entry.get("description") or "")
            titre = _sans_balises(html.unescape(texte))
            titre = re.sub(r"\s+", " ", titre).strip()
        title = (titre or "Untitled item")[:300]
        # Certains flux publient eux-mêmes le titre anglais dans leur description : le lire
        # est plus sûr que le reconstruire par traduction.
        if source.get("english_title"):
            anglais = _titre_anglais(entry)
            if anglais:
                title = anglais[:300]
        # « require » : le titre doit contenir ce fragment pour être retenu. Certains CERT
        # mêlent avis techniques et campagnes de sensibilisation ; le filtre les sépare sans
        # dépendre de la langue. Il s'applique AVANT la traduction, qui peut effacer le mot.
        requis = source.get("require")
        if requis and requis.casefold() not in title.casefold():
            skipped += 1
            log.info("  skipped (sans %s) [%s]: %s", requis, source["name"], title)
            continue
        # « require_any » : admission par liste, pour les sources dont on ne veut qu'une partie
        # de la production — un regulateur publie des sanctions et des guides, pas les deux.
        requis_parmi = source.get("require_any")
        if requis_parmi and not any(f.casefold() in title.casefold() for f in requis_parmi):
            skipped += 1
            log.info("  skipped (hors liste) [%s]: %s", source["name"], title)
            continue
        # « translate » vaut une langue depuis l'ouverture aux CERT nationaux ; True reste
        # accepté et signifie l'allemand, pour ne pas casser les sources déjà déclarées.
        langue = source.get("translate")
        if langue:
            title = translate_title(title, "de" if langue is True else str(langue))
        # Une écriture que nous ne pouvons ni traduire ni interpréter n'apporte rien au
        # lecteur : elle est écartée des flux multilingues, et comptée.
        if source.get("multilingue"):
            langue = detecter_langue(title)
            if langue in ("ja", "zh", "ko", "ru", "el", "ar", "he"):
                LANGUES_ECARTEES[source["name"]] = LANGUES_ECARTEES.get(source["name"], 0) + 1
                continue
        # Le titre decide de l'admission ; le resume informe le score. Juger sur le resume
        # laissait passer un article sur macOS parce qu'il contenait le mot « securite ».
        if filtered and not source.get("require_any") and not is_relevant(title):
            skipped += 1
            log.info("  skipped (off-topic) [%s]: %s", source["name"], title)
            continue
        short = _short_text(entry)
        requis_texte = source.get("require_any_texte")
        if requis_texte and not any(
                " ".join(str(fragment).split()).casefold() in " ".join(short.split()).casefold()
                for fragment in requis_texte):
            skipped += 1
            log.info("  skipped (hors texte) [%s]: %s", source["name"], title)
            continue
        incident_officiel = _est_divulgation_incident_officielle(
            source["name"], title, short)
        if ALERT_MODE and source["name"] in OFFICIAL_INCIDENT_SOURCES and not incident_officiel:
            skipped += 1
            log.info("  skipped (pas une divulgation d'incident) [%s]: %s",
                     source["name"], title)
            continue
        countries = detect_countries(short)
        # Une source nationale est rattachée à son pays même si le texte ne le nomme pas.
        home = source.get("country")
        if home and home not in countries:
            countries = (home,) + countries
        signaux = signaux_du_texte(short)
        score = sum(signaux.values()) + SOURCE_WEIGHTS.get(source["name"], 0)
        # Le plafond d'âge n'est plus décidé ici : il dépend de la couverture du jour, donc il
        # s'applique après le regroupement (voir apply_corroboration).
        badges = analyse_badges(short, countries)
        cves_trouvees = tuple(sorted(extract_cves(short)))
        ttps_trouves = detect_ttps(short)
        acteurs_trouves = detect_actors(short)
        # Une revendication d'extorsion est du texte tiers non vérifié. Ses mots-clés ne
        # doivent pas fabriquer un score (ni une stack, un CVE ou un acteur) : score fixe 1.
        non_verifiee = bool(source.get("unverified_claim"))
        if non_verifiee:
            signaux = {}
            score = SOURCE_WEIGHTS.get(source["name"], 0)
            badges = ""
            cves_trouvees = ()
            ttps_trouves = ()
            acteurs_trouves = ()
        # Sources bavardes (Mastodon) : sans CVE, sans acteur, sans TTP et sans rançongiciel,
        # le billet est une opinion ou une offre d'emploi, pas une information de veille.
        if source.get("strong") and not (cves_trouvees or ttps_trouves or acteurs_trouves
                                         or "🔥" in badges):
            skipped += 1
            log.info("  skipped (no strong signal) [%s]: %s", source["name"], title)
            continue
        articles.append(
            Article(
                source=source["name"],
                title=title,
                link=link,
                date=date,
                category=source["category"],
                tags=badges,
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=() if non_verifiee else detect_stack(short),
                cves=cves_trouvees,
                ttps=ttps_trouves,
                actors=acteurs_trouves,
                signaux_texte=signaux,
                detail=(f"{source['name']} claim — unverified." if non_verifiee else ""),
                incident_officiel=incident_officiel,
            )
        )
    # Les plus dangereux d'abord : si le plafond par source est atteint, on garde l'essentiel
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("%s: %d new%s", source["name"], len(articles),
             f", {skipped} off-topic skipped" if skipped else "")
    return _plafonner(articles, source.get("max", MAX_PER_SOURCE), source["name"]), None


def _plafonner(articles: list[Article], plafond: int, nom: str) -> list[Article]:
    """Coupe `articles` au plafond **en le disant** : une source tronquee doit se voir.

    Le journal annoncait « N new » avant la coupe : un operateur ne pouvait pas savoir que
    des articles avaient ete ecartes (M-1, audit du 13 decembre 2026).
    """
    if len(articles) <= plafond:
        return articles
    log.info("%s: %d kept of %d (cap %d)", nom, plafond, len(articles), plafond)
    return articles[:plafond]


def _tenter_source(nom: str, fonction, *, pour_rss: bool = False
                   ) -> tuple[list[Article], str | None]:
    """Exécute une source, mesure durée/octets et publie son SourceOutcome."""
    if _budget_epuise():
        erreur = f"{nom}: budget de collecte epuise"
        SOURCE_OUTCOMES[nom] = SourceOutcome(nom=nom, etat="erreur", tentatives=0,
                                             cause="budget")
        if pour_rss:
            SOURCE_RESULTS[nom] = (False, erreur, 0)
        log.warning("%s: budget de collecte epuise, source non tentee", nom)
        return [], erreur
    SOURCES_TENTEES.add(nom)
    _local.octets_source = 0
    _local.next_attempt_at = None
    _local.retry_after_s = None
    debut = time.perf_counter()
    try:
        articles, erreur = fonction()
    except Exception as exc:  # noqa: BLE001
        log.exception("%s: unexpected failure", nom)
        articles, erreur = [], f"{nom}: unexpected error ({type(exc).__name__})"
    duree_ms = max(0, int((time.perf_counter() - debut) * 1000))
    etat = "erreur" if erreur else (
        "cache_perime" if nom in CACHE_FALLBACKS else "ok"
    )
    SOURCE_OUTCOMES[nom] = SourceOutcome(
        nom=nom,
        etat=etat,
        tentatives=1,
        articles=len(articles),
        octets=int(getattr(_local, "octets_source", 0)),
        duree_ms=duree_ms,
        cache_age_s=CACHE_FALLBACKS.get(nom) if etat == "cache_perime" else None,
        cause=_error_kind(erreur) if erreur else None,
        next_attempt_at=getattr(_local, "next_attempt_at", None),
    )
    # Mémorisé ici car c'est le seul endroit qui connaît le nom de la source et son résultat.
    # L'écriture SQLite se fait plus tard, hors des fils d'exécution.
    if pour_rss:
        SOURCE_RESULTS[nom] = (erreur is None, erreur, len(articles))
    return articles, erreur


def collect_source(source: dict, since: datetime, seen: set[str]) -> tuple[list[Article], str | None]:
    """Frontière de fiabilité : aucune exception inattendue ne sort d'une source."""
    return _tenter_source(
        source["name"],
        lambda: collect_rss(thread_session(), source, since, seen),
        pour_rss=True,
    )


def check_feeds(session: requests.Session | None = None) -> int:
    """Mode `--check-feeds` : teste les flux et signale les morts, sans envoyer d'e-mail."""
    charger_perimetre()
    session = session or create_session()
    ok = 0
    problems: list[str] = []
    sources_actives = [s for s in RSS_SOURCES if not s.get("disabled")]
    for source in sources_actives:
        try:
            # Le plafond de la source, sinon « Tester les sources » declare Elastic morte
            # alors que le run quotidien la lit (son flux pese 8,9 Mo).
            response = fetch_feed(session, source["url"], plafond=source.get("taille_max"))
            feed = feedparser.parse(response.donnees)
            if not feed.entries:
                problems.append(source["name"])
                print(f"KO   {source['name']:<32} 0 entry")
                continue
            latest = ""
            for entry in feed.entries:
                t = entry.get("published_parsed") or entry.get("updated_parsed")
                if t:
                    try:
                        latest = datetime(*t[:6], tzinfo=timezone.utc).strftime("%Y-%m-%d")
                    except (TypeError, ValueError):
                        pass  # date de publication illisible : la fraicheur n est pas calculee
                    break
            ok += 1
            print(f"OK   {source['name']:<32} {len(feed.entries):3d} entries  latest={latest or '?'}")
        except (requests.RequestException, ValueError, OSError) as exc:
            problems.append(source["name"])
            print(f"KO   {source['name']:<32} {exc}")
    print(f"\n{ok}/{len(sources_actives)} feeds OK; problems: {', '.join(problems) or 'none'}")
    # L'état enregistré par les runs précédents : un test isolé ne dit rien de la durée d'une panne.
    conn = open_db()
    etats = source_statuses(conn, datetime.now(timezone.utc))
    if conn is not None:
        conn.close()
    en_panne = [e for e in etats if e["statut"] in ("dead", "moved", "blocked", "quiet")]
    if en_panne:
        print("\nÉtat enregistré par les runs précédents :")
        for e in en_panne[:20]:
            duree = f", muet depuis {e['age_article']} j" if e["age_article"] is not None else ""
            print(f"  {e['statut']:<9} {e['nom']:<32} {e['echecs']} échec(s){duree}")
    return 0 if not problems else 1


def check_country_links(session: requests.Session | None = None) -> int:
    """Mode `--check-links` : vérifie que tous les liens nationaux des rubriques répondent."""
    charger_perimetre()
    session = session or create_session()
    ok = 0
    problems: list[str] = []
    for code, info in COUNTRIES.items():
        for label, url in info["links"]:
            try:
                response = session.get(url, timeout=TIMEOUT, allow_redirects=True, stream=True)
                try:
                    status = response.status_code
                finally:
                    response.close()
            except requests.RequestException as exc:
                problems.append(f"{code} {label}")
                print(f"KO   {info['flag']} {label:<24} {exc}")
                continue
            if status >= 400:
                problems.append(f"{code} {label} ({status})")
                print(f"KO   {info['flag']} {label:<24} HTTP {status}")
            else:
                ok += 1
                print(f"OK   {info['flag']} {label:<24} HTTP {status}")
    print(f"\n{ok}/{ok + len(problems)} country links OK; problems: {', '.join(problems) or 'none'}")
    return 0 if not problems else 1


# --- Cache du catalogue KEV ---------------------------------------------------
def _read_kev_cache_meta() -> tuple[list[dict], int | None]:
    """Le cache KEV et l'âge de sa date de collecte, en secondes si elle est lisible."""
    try:
        data = json.loads(Path(KEV_CACHE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return [], None
    if not isinstance(data, dict):
        return [], None
    vulns = data.get("vulnerabilities", [])
    if not isinstance(vulns, list):
        return [], None
    valides = [v for v in vulns if isinstance(v, dict)]
    collecte = _date_iso(data.get("fetched_at"))
    if collecte is not None and collecte.tzinfo is None:
        collecte = collecte.replace(tzinfo=timezone.utc)
    age = (max(0, int((datetime.now(timezone.utc) - collecte).total_seconds()))
           if collecte is not None else None)
    return valides, age


def _read_kev_cache() -> list[dict]:
    return _read_kev_cache_meta()[0]


def _write_kev_cache(vulns: list[dict]) -> None:
    keep = ("cveID", "dateAdded", "vendorProject", "product", "shortDescription",
            "knownRansomwareCampaignUse", "requiredAction", "dueDate", "cwes")
    reduced = [{k: v.get(k) for k in keep} for v in vulns if isinstance(v, dict) and v.get("cveID")]
    _write_json_atomic(
        KEV_CACHE_FILE,
        {"fetched_at": datetime.now(timezone.utc).isoformat(), "vulnerabilities": reduced},
    )


#: Le patch de `getaddrinfo` est global au processus : deux appels simultanes se marcheraient
#: dessus, et le premier restaurerait la fonction pendant que le second la remplace encore.
#: Les collecteurs API tournent dans un pool : les sections critiques sont donc serialisees.
_LOCK_DNS = threading.Lock()
_DNS_LOCAL = threading.local()


@contextlib.contextmanager
def ipv4_only():
    """Force IPv4 le temps d'un appel.

    L'API Ransomware.live publie un enregistrement AAAA, mais le vhost IPv6 sert le site et
    renvoie 404 sur /v2/... : depuis un reseau qui privilegie IPv6 (Windows, la plupart des
    operateurs), l'API parait hors service alors qu'elle repond parfaitement en IPv4.
    """
    if getattr(_DNS_LOCAL, "actif", False):
        raise RuntimeError("ipv4_only() ne peut pas etre imbrique dans le meme fil")
    # Entre fils differents, attendre est le comportement attendu : le pool API peut appeler
    # simultanement Ransomware.live et RansomLook, et le patch DNS global doit rester exclusif.
    with _LOCK_DNS:
        _DNS_LOCAL.actif = True
        original = socket.getaddrinfo

        def _filtre(*args, **kwargs):
            return [r for r in original(*args, **kwargs) if r[0] == socket.AF_INET]

        socket.getaddrinfo = _filtre
        try:
            yield
        finally:
            socket.getaddrinfo = original
            _DNS_LOCAL.actif = False


def collect_ransomware_victims(session: requests.Session, since: datetime):
    """Victimes des sites de fuite : PRO `/victims/recent` si cle, sinon v2 anonyme.

    Le swagger PRO est sur /swagger.json et ses chemins n'ont pas de /v2 : `/victims/recent`
    rend `{"victims": [...]}` avec `permalink` et `discovered`. Verifie le 20/12 :
    `api-pro.../v2/recentvictims` renvoie 404. Si le PRO echoue (HTTP non 200, reseau,
    charge invalide), on retombe sur l'API v2 anonyme. On date sur `discovered` (repli
    `attackdate`) : une revendication publiee aujourd'hui pour une attaque ancienne doit
    sortir aujourd'hui.
    """
    url_pro = "https://api-pro.ransomware.live/victims/recent?order=discovered"
    url_anon = "https://api.ransomware.live/v2/recentvictims"
    victimes = None
    erreur_pro = ""
    if RANSOMWARE_API_KEY:
        try:
            with ipv4_only():
                response = session.get(url_pro, headers={"X-API-KEY": RANSOMWARE_API_KEY},
                                       timeout=TIMEOUT, stream=True, allow_redirects=False)
                if response.status_code == 200:
                    donnees = _json_borne(response)
                    victimes = donnees.get("victims") if isinstance(donnees, dict) else None
                else:
                    erreur_pro = f"HTTP {response.status_code}"
                    response.close()
        except (requests.RequestException, ValueError, AttributeError) as exc:
            erreur_pro = _raison_courte(exc)
        if victimes is not None and not isinstance(victimes, list):
            victimes = None
            erreur_pro = "payload PRO invalide"
        if not isinstance(victimes, list) and RANSOMWARE_API_KEY:
            log.warning("%s: PRO indisponible (%s), repli v2 anonyme",
                        SOURCE_RANSOMWARE_API, erreur_pro or "reponse inattendue")
    if victimes is None:
        try:
            with ipv4_only():
                response = session.get(url_anon, timeout=TIMEOUT, stream=True)
                _verifier(response)
                victimes = _json_borne(response)
            if not isinstance(victimes, list):
                raise ValueError("invalid payload")
        except (requests.RequestException, ValueError, AttributeError) as exc:
            log.warning("%s: %s", SOURCE_RANSOMWARE_API, exc)
            return [], f"{SOURCE_RANSOMWARE_API}: {_raison_courte(exc)}"

    articles = []
    for v in victimes:
        if not isinstance(v, dict):
            continue
        try:
            date = datetime.fromisoformat(
                str(v.get("discovered") or v.get("attackdate") or "").replace("Z", "+00:00"))
        except (TypeError, ValueError):
            continue
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        date = date.astimezone(timezone.utc)
        if date < since:
            continue
        victim = str(v.get("victim") or "").strip()
        group = str(v.get("group") or "").strip()
        link = str(v.get("permalink") or v.get("url") or "").strip()
        if not victim or not link.startswith(("http://", "https://")):
            continue
        code = str(v.get("country") or "").strip().upper()
        # Le pays vient du champ structure : la rubrique nationale se remplit sans detection textuelle.
        pays = (code,) if code in COUNTRIES else ()
        # Meme logique que le KEV : la publication d'une victime est une attaque averee, donc un
        # socle de points au-dessus de la detection par mots-cles.
        texte = f"{victim} {group} ransomware attack"
        signaux = signaux_du_texte(texte)
        score = sum(signaux.values()) + 3
        if pays:
            # Benelux et France pesent plus lourd que le reste de l'empreinte.
            points_pays = 3 if code in HOME_COUNTRIES else 1
            score += points_pays
            signaux["pays"] = max(signaux.get("pays", 0), points_pays)
        detail = " · ".join(x for x in (
            f"Groupe : {group}" if group else "",
            f"Secteur : {v.get('activity')}" if v.get("activity") else "",
            f"Données : {v.get('data_size')}" if v.get("data_size") else "",
            f"Attaque : {str(v.get('attackdate') or '')[:10]}" if v.get("attackdate") else "",
        ) if x)
        articles.append(Article(
            source=SOURCE_RANSOMWARE_API,
            title=(f"{victim} — revendiqué par {group}" if group else victim)[:300],
            link=link,
            date=date,
            category=DARKWEB,
            detail=detail,
            tags=analyse_badges(texte, pays),
            score=score,
            severity=severity_badge(score),
            countries=pays,
            signaux_texte=signaux,
            contexte_score=3,
        ))
    log.info("%s: %d new", SOURCE_RANSOMWARE_API, len(articles))
    return articles, None


def collect_ransomware_taxii(session: requests.Session, since: datetime,
                             seen: set[str]) -> tuple[list[Article], str | None]:
    """Profils de groupes du TAXII PRO Ransomware.live (pas les victimes : elles restent en v2).

    Le flux STIX 2.1 est pagine (`more`, `next`) et filtre par `added_after`. Seuls les
    `intrusion-set` deviennent des articles : un profil nouveau ou modifie est un signal
    de contexte (ex. le 20/12, medusalocker : 223 revendications en 7 jours, victimes
    masquees par Ransomware.live). Les indicators et relationships sont ignores ici.
    Sans cle PRO, le collecteur ne fait aucune requete et ne signale pas de panne.
    """
    if not RANSOMWARE_API_KEY:
        return [], None
    entetes = {"X-Api-Key": RANSOMWARE_API_KEY,
               "Accept": "application/taxii+json;version=2.1"}
    params = {"added_after": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "limit": 1000}
    articles: list[Article] = []
    jetons_vus: set[str] = set()
    for _ in range(MAX_TAXII_PAGES):
        try:
            with ipv4_only():
                reponse = session.get(RANSOMWARE_TAXII_OBJECTS, params=params,
                                      headers=entetes, timeout=TIMEOUT, stream=True,
                                      allow_redirects=False)
                if 300 <= reponse.status_code < 400:
                    code = reponse.status_code
                    reponse.close()
                    message = f"{SOURCE_RANSOMWARE_TAXII}: HTTP {code} (redirection refusee)"
                    log.warning(message)
                    return articles, message
                _verifier(reponse)
                donnees = _json_borne(reponse)
        except Exception as exc:  # noqa: BLE001 - frontiere : une source ne tue pas le run
            message = f"{SOURCE_RANSOMWARE_TAXII}: {_raison_courte(exc)}"
            log.warning(message)
            return articles, message
        # TAXII 2.1 omet « objects » quand la page est vide : le serveur PRO répond
        # exactement {"more": false} (constaté le 21/12/2026 à 23 h). Ce n'est pas une
        # réponse invalide et cela ne doit pas compter comme une erreur de source.
        objets = donnees.get("objects", []) if isinstance(donnees, dict) else None
        if not isinstance(objets, list):
            message = f"{SOURCE_RANSOMWARE_TAXII}: format inattendu"
            log.warning(message)
            return articles, message
        for objet in objets:
            if not isinstance(objet, dict) or objet.get("type") != "intrusion-set":
                continue
            nom = " ".join(str(objet.get("name") or "").split())
            identifiant = str(objet.get("id") or "")
            if not nom or len(nom) > 300 or not identifiant.startswith("intrusion-set--"):
                continue
            queue = identifiant.rsplit("--", 1)[-1]
            try:
                UUID(queue)
            except ValueError:
                continue
            try:
                date_ = datetime.fromisoformat(
                    str(objet.get("modified") or objet.get("created") or "").replace("Z", "+00:00"))
            except ValueError:
                continue
            if date_.tzinfo is None:
                date_ = date_.replace(tzinfo=timezone.utc)
            date_ = date_.astimezone(timezone.utc)
            lien = (f"{SOURCE_LINKS[SOURCE_RANSOMWARE_TAXII]}group/{quote(nom)}"
                    f"#taxii-{queue[:8]}-{date_.strftime('%Y-%m-%dT%H:%M:%S.%fZ')}")
            if lien in seen:
                continue
            description = _sans_balises(str(objet.get("description") or ""))
            description = " ".join(description.split())
            morceaux = [description] if description else []
            alias = objet.get("aliases")
            if isinstance(alias, list) and alias:
                alias_propres = [_normaliser_titre(str(x)) for x in alias[:6]]
                alias_propres = [x for x in alias_propres if x]
                if alias_propres:
                    morceaux.append("Aliases: " + ", ".join(alias_propres))
            if objet.get("first_seen"):
                premier_vu = _normaliser_titre(str(objet["first_seen"]))
                if premier_vu:
                    morceaux.append("First seen: " + premier_vu[:10])
            texte = f"{nom} ransomware {description}"
            signaux = signaux_du_texte(texte)
            score = sum(signaux.values()) + SOURCE_WEIGHTS.get(SOURCE_RANSOMWARE_TAXII, 0)
            articles.append(Article(
                source=SOURCE_RANSOMWARE_TAXII,
                title=f"Ransomware.live group profile: {nom}"[:300],
                link=lien, date=date_, category=DARKWEB,
                detail=" · ".join(morceaux)[:900], tags=analyse_badges(texte, ()),
                score=score, severity=severity_badge(score),
                ttps=detect_ttps(texte), actors=(nom,),
                signaux_texte=signaux,
            ))
        if not donnees.get("more"):
            break
        suivant = str(donnees.get("next") or "")
        if not suivant or suivant in jetons_vus:
            message = f"{SOURCE_RANSOMWARE_TAXII}: pagination incomplete (curseur invalide)"
            log.warning(message)
            return articles, message
        jetons_vus.add(suivant)
        params["next"] = suivant
    else:
        message = (f"{SOURCE_RANSOMWARE_TAXII}: pagination incomplete "
                   f"(plus de {MAX_TAXII_PAGES} pages)")
        log.warning(message)
        return articles, message
    log.info("%s: %d new", SOURCE_RANSOMWARE_TAXII, len(articles))
    return articles, None


_RANSOMLOOK_GENERIQUE = re.compile(r"(?i)^company\s*#\s*\d+$")
_RANSOMLOOK_CRYPTIQUE = re.compile(r"^[a-z]{7,}$")
_RANSOMLOOK_ARCHIVE = re.compile(
    r"(?i)\b(?:archive|archives|dump|dumps|backup|backups|logs|records|export"
    r"|documentation|documents?|files?|repository|dataset)\b")


def qualite_libelle_revendication(victime: str) -> str:
    """Classe un libelle de victime RansomLook sans le confondre avec une organisation.

    Trois artefacts vus le 20/12 dans les 1 978 reclamations des 30 derniers jours :
    les placeholders « Company #242 » de n0n, les libelles cryptiques de bavacai
    (baaajai, aaqabay) et les descriptions de lots (archive, dump, logs). Ces derniers
    disent ce qui a fuite, pas qui : les deux premiers sont ecartes du rapport, le
    troisieme reste signale. Les motifs restent etroits pour ne pas prendre Apollo
    (6 lettres), Alibaba ou Leclerc pour du bruit. Le test est insensible a la casse, mais
    exige une lettre repetee au moins 4 fois : baaajai et aaqabay restent cryptiques,
    alibaba et leclerc non.
    """
    libelle = " ".join(victime.split())
    if _RANSOMLOOK_GENERIQUE.fullmatch(libelle):
        return "générique"
    libelle_cf = libelle.casefold()
    if (_RANSOMLOOK_CRYPTIQUE.fullmatch(libelle_cf) and len(set(libelle_cf)) <= 4
            and max(Counter(libelle_cf).values()) >= 4):
        return "cryptique"
    if _RANSOMLOOK_ARCHIVE.search(libelle):
        return "archive"
    return ""


def analyser_volumes_ransomlook(releves: list[tuple[str, str, datetime]],
                                maintenant: datetime) -> dict[str, dict]:
    """Groupes en pic sur les 7 derniers jours complets, style Vigil mais avec qualite.

    `releves` : (groupe, victime, date de decouverte). Sont retenus les groupes qui
    cumulent au moins 5 revendications sur au moins 3 jours ET au moins 3 fois leur
    moyenne hebdomadaire des 8 semaines precedentes (ou aucune reference : nouveau venu).
    C'est un signal heuristique, pas un test statistique. Le compteur porte sur toutes
    les revendications ; les libelles cryptiques et descriptifs sont comptes a part pour
    rendre le volume interpretable (bavacai : 246 au total, dont 29 cryptiques et 49 archives).
    """
    fin7 = maintenant.astimezone(timezone.utc).date() - timedelta(days=1)
    debut7 = fin7 - timedelta(days=6)
    debut_ref = debut7 - timedelta(days=56)
    stats: dict[str, dict] = {}

    def entree(groupe: str) -> dict:
        return stats.setdefault(groupe, {
            "n7": 0, "jours": set(), "ref": 0,
            "generique": 0, "cryptique": 0, "archive": 0,
        })

    for groupe, victime, date in releves:
        jour = date.astimezone(timezone.utc).date()
        if debut7 <= jour <= fin7:
            e = entree(groupe)
            e["n7"] += 1
            e["jours"].add(jour)
            qualite = qualite_libelle_revendication(victime)
            if qualite:
                e[{"générique": "generique", "cryptique": "cryptique",
                   "archive": "archive"}[qualite]] += 1
        elif debut_ref <= jour < debut7:
            entree(groupe)["ref"] += 1

    sortie: dict[str, dict] = {}
    for groupe, e in stats.items():
        if e["n7"] < 5 or len(e["jours"]) < 3:
            continue
        base_sem = e["ref"] / 8
        if e["ref"] and e["n7"] < max(5, 3 * base_sem):
            continue
        e["base_sem"] = round(base_sem, 1)
        e["ratio"] = round(e["n7"] / base_sem, 1) if base_sem else None
        e["jours"] = len(e["jours"])
        sortie[groupe] = e
    return sortie


def _telecharger_revendications_ransomlook(
        session: requests.Session, debut, fin, *, echeance: float | None = None,
        maximum: int | None = None,
        deja: set[tuple[str, str, str]] | None = None,
) -> tuple[list[tuple[str, str, datetime]], str | None]:
    """Lit `/api/posts?from=&to=` jour par jour et rend (groupe, victime, date) uniques.

    Le budget est global a l'appel (il peut couvrir la fenetre recente et la reference) :
    maximum de releves et echeance monotone partagee. Une source hostile est ainsi bornee
    avant d'accumuler 64 reponses sous plafond unitaire.
    """
    echeance = time.monotonic() + MAX_RANSOMLOOK_SECONDES if echeance is None else echeance
    maximum = MAX_RANSOMLOOK_RELEVES if maximum is None else maximum
    releves: list[tuple[str, str, datetime]] = []
    deja = set() if deja is None else deja
    if maximum <= 0 or time.monotonic() > echeance:
        return releves, f"{SOURCE_RANSOMLOOK}: budget de collecte depasse"
    for decalage in range((fin - debut).days + 1):
        jour = debut + timedelta(days=decalage)
        try:
            with ipv4_only():
                reponse = _get_publique(
                    session, RANSOMLOOK_POSTS_URL,
                    params={"from": jour.isoformat(), "to": jour.isoformat()},
                    timeout=TIMEOUT, stream=True)
                _verifier(reponse)
                donnees = _json_borne(reponse)
        except Exception as exc:  # noqa: BLE001 - frontiere : une source ne tue pas le run
            message = f"{SOURCE_RANSOMLOOK}: {type(exc).__name__}: {exc}"[:200]
            log.warning(message)
            return releves, message
        posts = donnees.get("posts") if isinstance(donnees, dict) else None
        if not isinstance(posts, list):
            return releves, f"{SOURCE_RANSOMLOOK}: format inattendu"
        for post in posts:
            if not isinstance(post, dict):
                continue
            groupe = " ".join(str(post.get("group_name") or "").split())
            victime = " ".join(str(post.get("post_title") or "").split())
            if not groupe or not victime or len(groupe) > 300 or len(victime) > 300:
                continue
            try:
                date_ = datetime.fromisoformat(
                    str(post.get("discovered") or "").replace("Z", "+00:00"))
            except ValueError:
                continue
            if date_.tzinfo is None:
                date_ = date_.replace(tzinfo=timezone.utc)
            date_ = date_.astimezone(timezone.utc)
            if date_ > datetime.now(timezone.utc) + timedelta(minutes=5):
                continue
            cle = (groupe.casefold(), victime.casefold(), date_.date().isoformat())
            if cle in deja:
                continue
            deja.add(cle)
            releves.append((groupe, victime, date_))
        if len(releves) > maximum or time.monotonic() > echeance:
            return releves, f"{SOURCE_RANSOMLOOK}: budget de collecte depasse"
    return releves, None


def collect_ransomlook(session: requests.Session, since: datetime,
                       seen: set[str]) -> tuple[list[Article], str | None]:
    """RansomLook par son API JSON, jour par jour, avec qualite et pics de volume.

    Une journee tient sous la coupure de reponse (~98 Ko), une fenetre de 30 jours non.
    On va jusqu'a 8 semaines en arriere pour la reference des pics du rapport quotidien ;
    en mode alerte, seuls les jours de `since` a aujourd'hui sont lus (pas de rappel des
    64 jours a chaque passage horaire). Seuls les posts posterieurs a `since` deviennent
    des articles ; un article par groupe en pic (score 9, sous le seuil d'alerte 14)
    resume le volume et la qualite des libelles.
    """
    maintenant = datetime.now(timezone.utc)
    fin = maintenant.date()
    debut_recent = since.astimezone(timezone.utc).date()
    if not ALERT_MODE:
        debut_recent = max(debut_recent, fin - timedelta(days=63))
    if debut_recent > fin:
        return [], None
    # La fenetre utile au rapport est lue d'abord ; la reference des pics (64 jours) n'est
    # lue qu'ensuite, sous le meme budget global, et seulement si elle est complete.
    echeance = time.monotonic() + MAX_RANSOMLOOK_SECONDES
    deja: set[tuple[str, str, str]] = set()
    releves, erreur = _telecharger_revendications_ransomlook(
        session, debut_recent, fin, echeance=echeance,
        maximum=MAX_RANSOMLOOK_RELEVES, deja=deja)
    if not releves and erreur:
        return [], erreur

    stats: dict[str, dict] = {}
    if not erreur and not ALERT_MODE:
        debut_reference = fin - timedelta(days=63)
        if debut_reference < debut_recent:
            reference, erreur_reference = _telecharger_revendications_ransomlook(
                session, debut_reference, debut_recent - timedelta(days=1),
                echeance=echeance,
                maximum=MAX_RANSOMLOOK_RELEVES - len(releves), deja=deja)
            if erreur_reference:
                erreur = erreur_reference
            else:
                releves = reference + releves
                stats = analyser_volumes_ransomlook(releves, maintenant)
        else:
            stats = analyser_volumes_ransomlook(releves, maintenant)

    articles: list[Article] = []
    for groupe, victime, date_ in releves:
        if date_ < since:
            continue
        qualite = qualite_libelle_revendication(victime)
        if qualite in ("générique", "cryptique"):
            continue  # un placeholder n'identifie pas une organisation : hors rapport
        cle = (groupe.casefold(), victime.casefold(), date_.date().isoformat())
        ancre = hashlib.sha256("\0".join(cle).encode("utf-8")).hexdigest()[:16]
        lien = f"{SOURCE_LINKS[SOURCE_RANSOMLOOK]}group/{quote(groupe)}#{ancre}"
        if lien in seen:
            continue
        titre = f"{victime} By {groupe}"[:300]
        texte = f"{titre} ransomware attack"
        pays = detect_countries(texte)
        signaux = signaux_du_texte(texte)
        score = sum(signaux.values()) + SOURCE_WEIGHTS.get(SOURCE_RANSOMLOOK, 0)
        detail = "RansomLook claim — unverified."
        if qualite == "archive":
            detail += " Descriptive label (document dump/archive), not a named organisation."
        pic = stats.get(groupe)
        if pic:
            detail += (f" Group volume: {pic['n7']} claims in the last 7 complete days vs "
                       f"{pic['base_sem']}/week over the previous 8 weeks"
                       + (f" (x{pic['ratio']})." if pic["ratio"] else " (no prior baseline)."))
        articles.append(Article(
            source=SOURCE_RANSOMLOOK, title=titre, link=lien, date=date_,
            category=DARKWEB, detail=detail, tags=analyse_badges(texte, pays), score=score,
            severity=severity_badge(score), countries=pays,
            stack=detect_stack(texte), cves=tuple(sorted(extract_cves(texte))),
            ttps=detect_ttps(texte), actors=detect_actors(texte),
            signaux_texte=signaux,
        ))

    fin7 = fin - timedelta(days=1)
    debut7 = fin7 - timedelta(days=6)
    semaine = fin7.isocalendar()
    for groupe, pic in stats.items():
        lien = (f"{SOURCE_LINKS[SOURCE_RANSOMLOOK]}group/{quote(groupe)}"
                f"#pic-{semaine.year}-W{semaine.week:02d}")
        if lien in seen:
            continue
        titre = f"Ransomware claim surge: {groupe} ({pic['n7']} in 7 days)"
        detail = (
            f"RansomLook: {pic['n7']} claims on {pic['jours']} days, "
            f"{debut7.isoformat()} to {fin7.isoformat()}, vs {pic['base_sem']}/week on average "
            f"over the previous 8 weeks"
            + (f" (x{pic['ratio']})." if pic["ratio"] else " (no prior baseline).")
            + f" Labels: {pic['generique']} placeholder, {pic['cryptique']} cryptic, "
              f"{pic['archive']} archive-like. Unverified claims: a signal to check, not confirmed victims."
        )
        articles.append(Article(
            source=SOURCE_RANSOMLOOK, title=titre, link=lien, date=maintenant,
            category=DARKWEB, detail=detail, score=9, severity=severity_badge(9),
            contexte_score=9,
        ))

    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("%s: %d new", SOURCE_RANSOMLOOK, len(articles))
    return articles, erreur


def collect_ransomfeed(session: requests.Session, since: datetime,
                       seen: set[str] | None = None) -> tuple[list[Article], str | None]:
    """Revendications récentes de Ransomfeed.it, API publique gratuite sans clé.

    Chaque entrée est une allégation du groupe, jamais une victime confirmée. Le poids de
    source reste à 1 : seule, cette source ne peut pas franchir le seuil d'alerte. Les
    champs texte sont bornés avant de devenir titre/détail ; seules les dates dans la
    fenêtre demandée sont retenues, et le lien reste sur le domaine officiel du service.
    """
    try:
        response = _get_publique(
            session, RANSOMFEED_URL, https_seulement=True, timeout=TIMEOUT, stream=True)
        _verifier(response)
        donnees = _json_borne(response)
    except Exception as exc:  # noqa: BLE001 - une source tierce ne tue pas la collecte
        message = f"{SOURCE_RANSOMFEED}: {type(exc).__name__}: {exc}"[:200]
        log.warning(message)
        return [], message
    if not isinstance(donnees, list):
        return [], f"{SOURCE_RANSOMFEED}: format inattendu"
    maintenant = datetime.now(timezone.utc)
    vus = set() if seen is None else seen
    articles: list[Article] = []
    for item in donnees[:200]:
        if not isinstance(item, dict):
            continue
        victime_brute = item.get("victim")
        groupe_brut = item.get("gang")
        date_brute = item.get("date")
        if not isinstance(victime_brute, str) or not isinstance(groupe_brut, str):
            continue
        if not isinstance(date_brute, str):
            continue
        victime = " ".join(victime_brute.split())[:300]
        groupe = " ".join(groupe_brut.split())[:200]
        if not victime or not groupe:
            continue
        try:
            date_ = datetime.fromisoformat(
                date_brute.strip().replace("Z", "+00:00"))
            if date_.tzinfo is None:
                date_ = date_.replace(tzinfo=timezone.utc)
            date_ = date_.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
        if date_ < since or date_ > maintenant + timedelta(minutes=5):
            continue
        brut = item.get("id")
        identifiant = str(brut).strip() if isinstance(brut, (int, str)) and not isinstance(brut, bool) else ""
        if not identifiant or len(identifiant) > 80 or not identifiant.isalnum():
            identifiant = hashlib.sha256(
                f"{victime}\0{groupe}\0{date_.isoformat()}".encode("utf-8")).hexdigest()[:16]
        lien = f"{SOURCE_LINKS[SOURCE_RANSOMFEED]}#claim-{quote(identifiant, safe='')}"
        if lien in vus:
            continue
        pays_brut = " ".join(str(item.get("country") or "").split())[:80]
        secteur = " ".join(str(item.get("work_sector") or "").split())[:120]
        titre = f"{victime} — claimed by {groupe}"[:300]
        # Ne jamais transformer le texte libre de la revendication en score ou en signaux :
        # poids fixe 1, aucun CVE/TTP/acteur/stack déduit de cette allégation non vérifiée.
        signaux: dict[str, int] = {}
        score = SOURCE_WEIGHTS.get(SOURCE_RANSOMFEED, 0)
        detail = (f"Ransomfeed claim — unverified. Group: {groupe}. "
                  f"Country: {pays_brut or 'n/a'}. Sector: {secteur or 'n/a'}.")
        articles.append(Article(
            source=SOURCE_RANSOMFEED, title=titre, link=lien, date=date_,
            category=DARKWEB, detail=detail, tags="",
            score=score, severity=severity_badge(score), countries=(),
            stack=(), cves=(), ttps=(), actors=(), signaux_texte=signaux,
        ))
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("%s: %d new", SOURCE_RANSOMFEED, len(articles))
    return articles, None


# Suffixes de domaine utilises pour rattacher une fuite a un pays de l'empreinte.
_TLD_COUNTRY = {
    "fr": "FR", "be": "BE", "nl": "NL", "lu": "LU", "de": "DE", "uk": "GB",
    "it": "IT", "es": "ES", "pl": "PL", "se": "SE", "dk": "DK", "fi": "FI",
    "at": "AT", "ch": "CH", "cz": "CZ", "pt": "PT", "gr": "GR", "ie": "IE",
    "lt": "LT", "lv": "LV", "ee": "EE", "hu": "HU", "ro": "RO", "sk": "SK",
    "si": "SI", "hr": "HR", "bg": "BG", "no": "NO",
}


def tld_country(domain: str) -> str:
    """Pays deduit du suffixe de domaine, uniquement s'il appartient a l'empreinte IBM."""
    domaine = (domain or "").strip().lower().rstrip(".")
    if "." not in domaine:
        return ""
    code = _TLD_COUNTRY.get(domaine.rsplit(".", 1)[-1], "")
    return code if code in COUNTRIES else ""


def collect_redhat(session: requests.Session, since: datetime):
    """CVE suivies par Red Hat, toutes distributions confondues.

    Red Hat n'expose pas de flux RSS : son API JSON rend, pour chaque CVE, la sévérité, la date
    de publication, le score CVSS et la description du Bugzilla — qui sert de titre. Le
    paramètre « after » travaille au jour près, donc on demande la veille et on refiltre sur
    l'horodatage exact.
    """
    url = "https://access.redhat.com/hydra/rest/securitydata/cve.json"
    params = {"per_page": 500, "after": (since - timedelta(days=1)).strftime("%Y-%m-%d")}
    try:
        response = session.get(url, params=params, timeout=TIMEOUT, stream=True,
                               headers={"Accept": "application/json", "User-Agent": USER_AGENT})
        _verifier(response)
        entrees = _json_borne(response)
        if not isinstance(entrees, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_REDHAT, exc)
        return [], f"{SOURCE_REDHAT}: {_raison_courte(exc)}"

    articles = []
    for entree in entrees:
        if not isinstance(entree, dict):
            continue
        cve = str(entree.get("CVE") or "").strip()
        if not cve.upper().startswith("CVE-"):
            continue
        try:
            date = datetime.strptime(str(entree.get("public_date") or "")[:19],
                                     "%Y-%m-%dT%H:%M:%S")
            date = date.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if date < since:
            continue
        description = str(entree.get("bugzilla_description") or "").strip()
        # Red Hat répète le nom du paquet dans sa description : « rsyslog: rsyslog: omdtls… ».
        description = re.sub(r"^([\w.+-]+): \1: ", r"\1: ", description)
        titre = description or cve
        if cve not in titre:
            titre = f"{cve}: {titre}"
        severite = str(entree.get("severity") or "").strip()
        brut = entree.get("cvss3_score") or entree.get("cvss_score")
        try:
            cvss = float(brut) if brut not in (None, "") else None
        except (TypeError, ValueError):
            cvss = None
        lien = str(entree.get("resource_url") or "").strip()
        if not lien.startswith(("http://", "https://")):
            lien = f"https://access.redhat.com/security/cve/{cve}"
        articles.append(Article(
            source=SOURCE_REDHAT,
            title=titre[:300],
            link=lien,
            date=date,
            category=ALERTS,
            detail=description[:400],
            tags=severite,
            severity=severite,
            cvss=cvss,
            cves=(cve,),
        ))
    log.info("%s: %d articles", SOURCE_REDHAT, len(articles))
    return articles, None


def collect_siemens(session: requests.Session, since: datetime):
    """Avis OT de Siemens, lus dans son flux CSAF (ROLIE JSON).

    Le flux RSS de Siemens repond 403 depuis le 11 decembre 2026 ; le flux CSAF, lui, rend 200
    et publie les memes avis : identifiant SSA, titre, resume et lien vers l'avis complet. Une
    mise a jour d'avis porte une date `updated` recente : c'est la plus recente des deux dates
    qui compte, sinon un avis corrige passerait inapercu.
    """
    try:
        response = session.get(SIEMENS_CSAF, timeout=TIMEOUT, stream=True,
                               headers={"Accept": "application/json", "User-Agent": USER_AGENT})
        _verifier(response)
        donnees = _json_borne(response)
        entrees = donnees["feed"]["entry"]
        if not isinstance(entrees, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError, KeyError, TypeError) as exc:
        log.warning("%s: %s", SOURCE_SIEMENS, exc)
        return [], f"{SOURCE_SIEMENS}: {_raison_courte(exc)}"

    articles = []
    for entree in entrees:
        if not isinstance(entree, dict):
            continue
        identifiant = str(entree.get("id") or "").strip()
        dates = []
        for cle in ("published", "updated"):
            brut = str(entree.get(cle) or "").strip()
            if not brut:
                continue
            try:
                quand = datetime.fromisoformat(brut.replace("Z", "+00:00"))
            except ValueError:
                continue
            dates.append(quand if quand.tzinfo else quand.replace(tzinfo=timezone.utc))
        if not dates:
            continue
        date = max(dates)
        if date < since:
            continue
        titre = str(entree.get("title") or "").strip() or identifiant
        if identifiant and identifiant not in titre:
            titre = f"{identifiant}: {titre}"
        # La page HTML de l'avis, pas le JSON CSAF : c'est elle qu'un lecteur peut ouvrir.
        lien = (f"https://cert-portal.siemens.com/productcert/html/{identifiant.lower()}.html"
                if identifiant else "")
        if not lien.startswith(("http://", "https://")):
            for candidat in entree.get("link") or []:
                if isinstance(candidat, dict) and str(candidat.get("rel")) == "self":
                    lien = str(candidat.get("href") or "").strip()
                    break
        if not lien.startswith(("http://", "https://")):
            lien = "https://cert-portal.siemens.com/productcert/"
        resume = ""
        contenu = entree.get("summary")
        if isinstance(contenu, dict):
            resume = re.sub(r"\s+", " ", str(contenu.get("content") or "")).strip()
        cves = tuple(sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", titre + " " + resume))))
        # Sans ce calcul, l'avis restait a zero et le poids 3 de la source ne s'appliquait
        # jamais : une SSA critique ne pouvait pas franchir le seuil d'alerte.
        texte = f"{titre} {resume}"
        signaux = signaux_du_texte(texte)
        score = sum(signaux.values()) + SOURCE_WEIGHTS.get(SOURCE_SIEMENS, 0)
        articles.append(Article(
            source=SOURCE_SIEMENS,
            title=titre[:300],
            link=lien,
            date=date,
            category=ALERTS,
            detail=resume[:400],
            tags=analyse_badges(texte, ()),
            score=score,
            severity=severity_badge(score),
            cves=cves,
            signaux_texte=signaux,
        ))
    log.info("%s: %d articles", SOURCE_SIEMENS, len(articles))
    return articles, None


def _url_recherche_edgar(depuis: datetime, jusqu_a: datetime, depuis_index: int = 0) -> str:
    """URL de la recherche plein texte d'EDGAR pour `[depuis, jusqu_a]`, page à `depuis_index`.

    La recherche accepte une plage de dates et le type de formulaire : c'est la seule sortie
    d'EDGAR qui rende les dépôts d'une période. `getcurrent` ne sert que les plus récents.
    """
    # `quote_via=quote` : `urlencode` seul écrit l'espace en `+`, et la recherche répond alors
    # 500 (mesuré : 500 avec `q=%22Item+1.05%22`, 200 avec `q=%22Item%201.05%22`).
    parametres = urlencode({
        "q": '"Item 1.05"',
        "forms": "8-K",
        "dateRange": "custom",
        "startdt": depuis.date().isoformat(),
        "enddt": jusqu_a.date().isoformat(),
        # 100 est le maximum servi par la recherche ; `from` pagine au-delà.
        "hits": "100",
        "from": str(depuis_index),
    }, quote_via=quote)
    return f"{EDGAR_RECHERCHE}?{parametres}"


def _total_edgar(hits: dict) -> int:
    """Nombre total de résultats : entier dans l'ancien index, objet `{"value": …}` depuis.

    Mesure du 1er janvier 2027 : `hits.total` vaut `{"value": 6, "relation": "eq"}`. Lire
    `.get("total")` comme un entier rendait zéro, donc la pagination s'arrêtait sur un chiffre
    faux — un index qui change de forme ne doit pas se traduire par « aucun dépôt ».
    """
    total = hits.get("total") if isinstance(hits, dict) else None
    if isinstance(total, dict):
        total = total.get("value")
    try:
        return max(0, int(total))
    except (TypeError, ValueError):
        return 0


def _societe_edgar(source: dict) -> str:
    """Nom de la société déposante, sans la queue `(CIK …)` que la recherche ajoute."""
    noms = source.get("display_names")
    if isinstance(noms, list) and noms:
        nom = re.sub(r"\s*\(CIK\s*\d+\)\s*$", "", str(noms[0])).strip()
        return nom or str(noms[0]).strip()
    ciks = source.get("ciks")
    if isinstance(ciks, list) and ciks:
        return f"CIK {ciks[0]}"
    return "SEC EDGAR"


def _depot_edgar(hit) -> dict | None:
    """Un dépôt retenu, ramené à son document principal — ou None si l'item n'y est pas.

    Trois filtres, tous appris sur le flux réel du 1er janvier 2027 :

    - `items` liste les rubriques réellement déclarées dans le formulaire. Une entrée peut
      apparaître parce qu'un **exhibit** mentionne « Item 1.05 » : le dépôt de Soluna Holdings
      du 17/12 (items 1.01, 3.02, 8.01, 9.01) ressortait ainsi. Sans « 1.05 » dans `items`, le
      dépôt n'est pas une divulgation d'incident et sort du lot ;
    - un même dépôt est servi plusieurs fois, une fois par document ; garder la forme
      principale (`file_type` égal à la forme) évite de lier un exhibit ;
    - `file_date` est la date de dépôt, la seule qui compte : `period_ending` est la date de
      l'événement et vieillit le dépôt de plusieurs jours.
    """
    if not isinstance(hit, dict):
        return None
    source = hit.get("_source")
    if not isinstance(source, dict):
        return None
    identifiant = str(hit.get("_id") or "")
    accession, _, fichier = identifiant.partition(":")
    accession = str(source.get("adsh") or accession).strip()
    if not accession or not fichier:
        return None
    items = source.get("items")
    if isinstance(items, list) and items:
        if "1.05" not in {str(item).strip() for item in items}:
            return None
    date = _date_iso(source.get("file_date"))
    if date is None:
        return None
    # `file_date` est une date seule : la SEC dépose en heure de l'Est, donc lire minuit UTC
    # ne peut que placer le dépôt un peu plus tôt dans la fenêtre, jamais l'en exclure.
    date = (date.replace(tzinfo=timezone.utc) if date.tzinfo is None
            else date.astimezone(timezone.utc))
    ciks = source.get("ciks")
    cik = str(ciks[0]).strip() if isinstance(ciks, list) and ciks else ""
    try:
        cik = str(int(cik))
    except (TypeError, ValueError):
        cik = ""
    forme = str(source.get("form") or "8-K").strip()
    principal = str(source.get("file_type") or "").strip() == forme
    return {
        "accession": accession,
        "fichier": fichier,
        "cik": cik,
        "date": date,
        "societe": _societe_edgar(source),
        "forme": forme,
        "items": [str(item).strip() for item in items] if isinstance(items, list) else [],
        "principal": principal,
    }


def collect_edgar_item_105(session: requests.Session, since: datetime):
    """Dépôts 8-K citant l'Item 1.05, lus sur une plage de dates (recherche plein texte).

    Remplace le flux `getcurrent`, qui ne rendait que les dépôts les plus récents : 100
    entrées couvrent 1 h 28, donc un passage quotidien perdait tout Item 1.05 publié en
    dehors de cette heure, sans que rien ne le signale. La recherche plein texte rend, elle,
    exactement les dépôts de la période — et `items` dit si le formulaire déclare vraiment la
    rubrique, au lieu de deviner l'item dans un résumé.

    Le lien rapporté est le document principal dans les Archives, la page qu'un lecteur peut
    ouvrir. La fenêtre est `EDGAR_DAYS`, jamais plus étroite que `since` : un dépôt du samedi
    doit apparaître au passage du lundi.
    """
    maintenant = datetime.now(timezone.utc)
    depuis = min(since, maintenant - timedelta(days=EDGAR_DAYS))
    depots: dict[str, dict] = {}
    lus = 0        # curseur de pagination, distinct du nombre de dépôts retenus
    try:
        for _ in range(EDGAR_MAX_REQUETES):
            if len(depots) >= EDGAR_MAX_DEPOTES:
                break
            url = _url_recherche_edgar(depuis, maintenant, lus)
            entetes = _entetes_agent_declare(url, "application/json") or {
                "Accept": "application/json"}
            if "User-Agent" not in entetes:
                log.warning("%s: aucun contact à déclarer (EMAIL_USER absent) ; efts.sec.gov "
                            "refuse les outils non déclarés et répondra probablement 403",
                            SOURCE_EDGAR)
            reponse = session.get(url, timeout=TIMEOUT, stream=True, headers=entetes)
            _verifier(reponse)
            donnees = _json_borne(reponse)
            hits = donnees.get("hits") if isinstance(donnees, dict) else None
            if not isinstance(hits, dict):
                raise ValueError("invalid payload")
            lot = hits.get("hits") or []
            if not isinstance(lot, list):
                raise ValueError("invalid payload")
            for element in lot:
                depot = _depot_edgar(element)
                if depot is None:
                    continue
                # Un dépôt servi plusieurs fois : la forme principale l'emporte.
                connu = depots.get(depot["accession"])
                if connu is None or (depot["principal"] and not connu["principal"]):
                    depots[depot["accession"]] = depot
            lus += len(lot)
            if not lot or lus >= _total_edgar(hits):
                break
    except (requests.RequestException, ValueError, AttributeError, KeyError, TypeError) as exc:
        log.warning("%s: %s", SOURCE_EDGAR, exc)
        return [], f"{SOURCE_EDGAR}: {_raison_courte(exc)}"

    articles = []
    for depot in depots.values():
        if depot["date"] < depuis:
            continue
        titre = f"{depot['societe']} — {depot['forme']}, Item 1.05"
        lien = EDGAR_ARCHIVES.format(
            cik=depot["cik"] or "0",
            accession=depot["accession"].replace("-", ""),
            fichier=quote(depot["fichier"]),
        ) if depot["cik"] else EDGAR_LIEN
        # Le résumé ne dit que ce que la recherche affirme : la société, la date de dépôt et
        # les rubriques déclarées. Rien n'est déduit du contenu du formulaire.
        detail = (f"Dépôt {depot['forme']} du {depot['date'].date().isoformat()} ; "
                  f"rubriques déclarées : {', '.join(depot['items']) or '1.05'}.")
        texte = f"{titre} {detail}"
        signaux = signaux_du_texte(texte)
        score = sum(signaux.values()) + SOURCE_WEIGHTS.get(SOURCE_EDGAR, 0)
        articles.append(Article(
            source=SOURCE_EDGAR,
            title=titre[:300],
            link=lien,
            date=depot["date"],
            category=INTEL,
            detail=detail[:400],
            tags=analyse_badges(texte, ()),
            score=score,
            severity=severity_badge(score),
            cves=(),
            signaux_texte=signaux,
            # Le drapeau n'est posé que par `collect_rss` ; un collecteur doit le poser lui-même,
            # sinon une divulgation officielle perd sa priorité d'alerte (et son ordre avant la
            # coupure du plafond). La règle reste celle du moteur : c'est le texte du dépôt qui
            # décide, ici le titre qui nomme la rubrique 1.05.
            incident_officiel=_est_divulgation_incident_officielle(
                SOURCE_EDGAR, titre, detail),
        ))
    log.info("%s: %d articles", SOURCE_EDGAR, len(articles))
    return articles, None


def _bulletin_gcp(entree: dict) -> dict | None:
    """Date réelle, sévérité, résumé et CVE d'un bulletin, lus dans son HTML.

    Le flux partage un seul `<updated>` (l'heure de reconstruction) et titre chaque entrée par
    un identifiant `GCP-2026-NNN` : sans lire le bloc « Published », les trente bulletins
    seraient datés du même instant et la source paraîtrait fraîche chaque jour.
    """
    contenu_html = ""
    contenu = entree.get("content") or []
    if contenu:
        contenu_html = str(contenu[0].get("value") or "")
    if not contenu_html:
        contenu_html = str(entree.get("summary") or "")
    if not contenu_html:
        return None
    trouve = re.search(r"Published:\s*(?:</strong>)?\s*(\d{4}-\d{2}-\d{2})", contenu_html)
    if not trouve:
        return None
    try:
        date = datetime.strptime(trouve.group(1), "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    severite = ""
    cellule = re.search(r"<td>\s*(Critical|High|Medium|Low)\s*</td>", contenu_html, re.I)
    if cellule:
        severite = cellule.group(1).capitalize()
    resume = ""
    bloc = re.search(r"<td>\s*(.*?)</td>", contenu_html, re.S)
    if bloc:
        resume = re.sub(r"\s+", " ", _sans_balises(html.unescape(bloc.group(1)))).strip()
    texte = re.sub(r"\s+", " ", html.unescape(_sans_balises(contenu_html))).strip()
    return {"date": date, "severite": severite, "resume": resume, "texte": texte,
            "cves": tuple(sorted(extract_cves(texte)))}


def collect_gcp(session: requests.Session, since: datetime):
    """Bulletins de sécurité Google Cloud, un flux Atom à part entière.

    `RSS_SOURCES` ne peut pas l'accueillir : les entrées ne portent ni date réelle ni sévérité
    dans les champs Atom, et les liens ne se distinguent que par leur ancre — les trente
    bulletins vivent sur une seule page. Le collecteur lit donc le HTML, garde le fragment dans
    le lien (deux bulletins, deux clés), date chaque article du `Published:` du bulletin, et
    note la fraîcheur de la même source : sans cela, la source serait datée de la reconstruction
    du flux et paraîtrait fraîche tous les jours, y compris le jour où Google cesse de publier.
    """
    try:
        reponse = session.get(GCP_FEED, timeout=TIMEOUT, stream=True,
                              headers={"User-Agent": USER_AGENT})
        _verifier(reponse)
        flux = feedparser.parse(_corps_borne(reponse))
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_GCP, exc)
        return [], f"{SOURCE_GCP}: {_raison_courte(exc)}"
    if not flux.entries:
        log.warning("%s: unreadable feed", SOURCE_GCP)
        return [], f"{SOURCE_GCP}: unreadable feed"

    articles = []
    fraicheur: datetime | None = None
    for entree in flux.entries:
        lu = _bulletin_gcp(entree)
        if lu is None:
            continue
        date = lu["date"]
        # La fraîcheur suit le bulletin le plus récent, même quand il sort de la fenêtre.
        if fraicheur is None or date > fraicheur:
            fraicheur = date
        if date < since:
            continue
        lien = str(entree.get("link") or "").strip()
        if not lien.startswith(("http://", "https://")):
            continue
        identifiant = str(entree.get("title") or "").strip() or "GCP"
        titre = f"{identifiant}: {lu['resume']}" if lu["resume"] else identifiant
        texte = f"{titre} {lu['texte']}"
        signaux = signaux_du_texte(texte)
        score = sum(signaux.values()) + SOURCE_WEIGHTS.get(SOURCE_GCP, 0)
        articles.append(Article(
            source=SOURCE_GCP,
            title=titre[:300],
            link=lien,
            date=date,
            category=ALERTS,
            detail=lu["resume"][:400],
            tags=analyse_badges(texte, ()),
            score=score,
            severity=lu["severite"] or severity_badge(score),
            cves=lu["cves"],
            signaux_texte=signaux,
        ))
    if fraicheur is not None:
        SOURCE_FRAICHEUR[SOURCE_GCP] = fraicheur.date().isoformat()
    log.info("%s: %d articles", SOURCE_GCP, len(articles))
    return articles, None


def collect_hibp(session: requests.Session, since: datetime):
    """Fuites publiees par Have I Been Pwned : nom, volume et date d'ajout.

    L'endpoint /breaches est public (pas de cle) ; il est filtre sur AddedDate pour ne garder
    que les fuites nouvelles depuis la derniere collecte.
    """
    url = "https://haveibeenpwned.com/api/v3/breaches"
    try:
        response = session.get(url, timeout=TIMEOUT, stream=True,
                               headers={"User-Agent": USER_AGENT})
        _verifier(response)
        fuites = _json_borne(response)
        if not isinstance(fuites, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_HIBP, exc)
        return [], f"{SOURCE_HIBP}: {_raison_courte(exc)}"

    articles = []
    for f in fuites:
        if not isinstance(f, dict):
            continue
        # Les listes de spam et les fuites fabriquees ne sont pas des incidents.
        if f.get("IsFabricated") or f.get("IsRetired") or f.get("IsSpamList"):
            continue
        try:
            ajout = datetime.strptime(str(f.get("AddedDate") or "")[:10], "%Y-%m-%d")
            ajout = ajout.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if ajout < since:
            continue
        nom = str(f.get("Name") or f.get("Title") or "").strip()
        if not nom:
            continue
        try:
            comptes = int(f.get("PwnCount") or 0)
        except (TypeError, ValueError):
            comptes = 0
        domaine = f.get("Domain")
        # Un champ de type inattendu ne doit pas supprimer la source entiere : l'entree garde sa
        # valeur par defaut et le reste du flux reste lisible (M-6).
        code = tld_country(domaine) if isinstance(domaine, str) else ""
        signaux = {"fuite": 6 + (1 if comptes >= 100_000 else 0)
                   + (1 if comptes >= 1_000_000 else 0)}
        score = signaux["fuite"]
        if code:
            points_pays = 3 if code in HOME_COUNTRIES else 1
            score += points_pays
            signaux["pays"] = points_pays
        brutes = f.get("DataClasses")
        donnees = (", ".join(str(x) for x in brutes if isinstance(x, (str, int)))[:120]
                   if isinstance(brutes, list) else "")
        articles.append(Article(
            source=SOURCE_HIBP,
            title=f"{nom} — {comptes:,} accounts exposed".replace(",", " ")[:300],
            link=f"https://haveibeenpwned.com/PwnedWebsites#{nom}",
            date=ajout,
            category=DARKWEB,
            detail=" · ".join(x for x in (f"Domain: {f.get('Domain')}" if f.get("Domain") else "",
                                          f"Data: {donnees}" if donnees else "") if x),
            tags="🔥" if f.get("IsSensitive") else "",
            score=score,
            severity=severity_badge(score),
            countries=(code,) if code else (),
            signaux_texte=signaux,
        ))
    log.info("%s: %d new", SOURCE_HIBP, len(articles))
    return articles, None


# --- Registre de verification des fuites (Have I Been Pwned) ------------------------------
# `collect_hibp` ne rapporte que les ajouts de la fenetre. Le catalogue complet, lui, sert de
# registre : il dit quelles revendications de fuite ont ete verifiees sur des donnees reelles,
# avec le compte exact, et lesquelles ne sont encore qu'une annonce. Mesure du 2 janvier 2027 :
# 1 068 entrees, 1,1 Mo, sans cle ; les revendications du jour (Prada, Cizhen, Zid, AnyDesk,
# Datadog, Zapier) n'y figurent pas encore, les fuites averees y figurent (Vail 8 945 406 le
# 30 decembre, StanleyBlackAndDecker 4 571 203 le 23, Nestle 1 048 287 le 20).
HIBP_CATALOGUE_URL = "https://haveibeenpwned.com/api/v3/breaches"
HIBP_CACHE_FILE = "hibp_cache.json"
HIBP_CACHE_VERSION = 1
#: Bornes : 1 068 entrees mesurees, deux fois la marge. Le catalogue grossit de quelques
#: entrees par semaine, pas de quoi le laisser sans plafond.
HIBP_CACHE_MAX = _env_int("HIBP_CACHE_MAX", 2200, 200)
#: Age maximal du catalogue avant relecture. Une verification a J-1 reste juste : une entree
#: ajoutee apres coup ne rend pas fausse une correspondance deja etablie.
HIBP_CACHE_HEURES = _env_int("HIBP_CACHE_HEURES", 24, 1)
#: Longueur minimale d'une cle de correspondance. En dessous, « MR » (57 678 comptes) ou « FF »
#: se confondraient avec n'importe quel sigle du rapport. Quatre lettres restent admises
#: (« Vail », 8 945 406 comptes), mais jamais un nombre seul : « 126 » n'est pas une marque.
HIBP_CLE_MIN = _env_int("HIBP_CLE_MIN", 4, 3)
#: Points donnes a un article dont la fuite est verifiee sur les donnees. Deux points : la
#: verification conforte, elle ne classe pas seule.
HIBP_BONUS = _env_int("HIBP_BONUS", 2, 0)


def _hibp_ascii(texte: str) -> str:
    decompose = unicodedata.normalize("NFKD", str(texte or ""))
    return "".join(ch for ch in decompose if not unicodedata.combining(ch))


def _hibp_cles(texte: str) -> dict[str, bool]:
    """Clefs d'un titre, et si le texte les ecrit comme un nom propre.

    « Stanley Black & Decker » doit rencontrer la clef `stanleyblackanddecker` du registre, et
    « stanleyblackanddecker.com » aussi. Le drapeau de nom propre repond a l'autre moitie du
    probleme : une marque s'ecrit avec une majuscule. Sans lui, `start_tls()` designait la fuite
    « Start » de 7 455 386 comptes, et tout titre anglais contenant un mot courant devenait une
    fuite verifiee.
    """
    # « Stanley Black & Decker » est enregistre « StanleyBlackAndDecker » : sans cette
    # equivalence, le nom commercial le plus courant ne rencontrerait jamais sa fiche. Le « & »
    # reste un jeton a part pour ne pas fausser le drapeau de nom propre : il n'a pas de casse.
    plat = _hibp_ascii(texte)
    mots = list(re.finditer(r"[A-Za-z0-9]+|&", plat))
    cles: dict[str, bool] = {}
    for i in range(len(mots)):
        # Cinq mots accolés : « Stanley Black and Decker » en compte cinq une fois
        # l'esperluette ecrite.
        for taille in (1, 2, 3, 4, 5):
            bloc = mots[i:i + taille]
            if len(bloc) < taille:
                break
            cle = "".join("and" if m.group(0) == "&" else m.group(0).lower() for m in bloc)
            if len(cle) < HIBP_CLE_MIN or cle.isdigit():
                continue
            # Une marque porte une majuscule ou un chiffre (« d0wnp0ur ») ; le mot courant qui
            # suit un point de code, lui, est en minuscules.
            propre = all(m.group(0) == "&" or m.group(0)[0].isupper()
                         or any(c.isdigit() for c in m.group(0)) for m in bloc)
            cles[cle] = cles.get(cle, False) or propre
    return cles


def _hibp_cle_entree_valide(cle: str) -> bool:
    return len(cle) >= HIBP_CLE_MIN and not cle.isdigit()


def _hibp_cle_entree(fuite: dict) -> str:
    """Clef d'une entree du registre : son nom accolé, ou le nom de domaine sans TLD."""
    for source in (fuite.get("Name"), fuite.get("Title")):
        cle = "".join(m for m in re.findall(r"[a-z0-9]+", _hibp_ascii(str(source or "")).lower()))
        if _hibp_cle_entree_valide(cle):
            return cle
    domaine = _hibp_ascii(str(fuite.get("Domain") or "")).lower()
    label = domaine.split(".")[0] if domaine else ""
    label = "".join(re.findall(r"[a-z0-9]+", label))
    return label if _hibp_cle_entree_valide(label) else ""


def charger_index_hibp() -> dict:
    """Registre en cache, ou {} si absent, illisible ou d'une autre version."""
    try:
        brut = json.loads(Path(HIBP_CACHE_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        return {}
    if not isinstance(brut, dict) or brut.get("version") != HIBP_CACHE_VERSION:
        return {}
    entrees = brut.get("entrees")
    return {"maj": str(brut.get("maj") or ""),
            "entrees": {str(k): v for k, v in entrees.items() if isinstance(v, dict)}
            if isinstance(entrees, dict) else {}}


def _enregistrer_index_hibp(index: dict) -> None:
    entrees = index.get("entrees") or {}
    if len(entrees) > HIBP_CACHE_MAX:
        # Les plus recemment ajoutees d'abord : ce sont elles qui peuvent encore manquer au
        # rapport, les anciennes ont deja eu leur chance.
        gardees = sorted(entrees.items(),
                         key=lambda kv: str(kv[1].get("date") or ""), reverse=True)[:HIBP_CACHE_MAX]
        entrees = dict(gardees)
    if not _write_json_atomic(HIBP_CACHE_FILE, {
            "version": HIBP_CACHE_VERSION, "maj": index.get("maj") or "",
            "entrees": entrees}):
        log.warning("%s: cache de verification non ecrit", SOURCE_HIBP)


def index_hibp(session: requests.Session) -> dict:
    """Registre de verification, relu au plus une fois par `HIBP_CACHE_HEURES`.

    Une lecture ratee ne fait jamais echouer le passage : le cache precedent reste utilise, et
    s'il n'y en a pas, aucune revendication n'est annotee — mieux vaut pas de verification
    qu'une verification inventee.
    """
    cache = charger_index_hibp()
    if cache.get("entrees") and cache.get("maj"):
        try:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(cache["maj"])
        except (TypeError, ValueError):
            age = None
        if age is not None and age < timedelta(hours=HIBP_CACHE_HEURES):
            return cache["entrees"]
    try:
        reponse = session.get(HIBP_CATALOGUE_URL, timeout=TIMEOUT, stream=True,
                              headers={"User-Agent": USER_AGENT})
        _verifier(reponse)
        try:
            fuites = _json_borne(reponse)
        finally:
            reponse.close()
        if not isinstance(fuites, list):
            raise ValueError("catalogue inattendu")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: registre indisponible (%s), cache conserve",
                    SOURCE_HIBP, _raison_courte(exc))
        return cache.get("entrees") or {}
    entrees: dict[str, dict] = {}
    for fuite in fuites:
        if not isinstance(fuite, dict):
            continue
        # Les listes de spam et les fuites fabriquees ne verifient rien.
        if fuite.get("IsFabricated") or fuite.get("IsRetired") or fuite.get("IsSpamList"):
            continue
        cle = _hibp_cle_entree(fuite)
        if not cle:
            continue
        try:
            comptes = int(fuite.get("PwnCount") or 0)
        except (TypeError, ValueError):
            comptes = 0
        entree = {"nom": str(fuite.get("Name") or fuite.get("Title") or "")[:80],
                  "comptes": comptes,
                  "date": str(fuite.get("BreachDate") or fuite.get("AddedDate") or "")[:10],
                  "verifie": bool(fuite.get("IsVerified"))}
        connu = entrees.get(cle)
        if connu is None or entree["comptes"] > connu.get("comptes", 0):
            entrees[cle] = entree
    if not entrees:
        return cache.get("entrees") or {}
    _enregistrer_index_hibp({"maj": datetime.now(timezone.utc).isoformat(), "entrees": entrees})
    log.info("%s: registre de verification, %d fuites", SOURCE_HIBP, len(entrees))
    return entrees


def _hibp_pour_article(a: Article, index: dict) -> dict | None:
    """Entree du registre qui correspond a cet article, ou None.

    Le titre seul est eprouve, jamais l'hote du lien : nos liens pointent vers la redaction, pas
    vers l'entreprise victime. Mesure du 2 janvier 2027 — l'hote annoncait « Substack »
    (663 121 comptes) pour un article heberge sur substack.com et « Malwarebytes » (111 623)
    pour le blog de Malwarebytes : la plateforme qui publie, pas la fuite.
    """
    if not index:
        return None
    meilleur: dict | None = None
    for cle, propre in _hibp_cles(a.title).items():
        if not propre:
            continue
        entree = index.get(cle)
        if entree is None:
            continue
        if meilleur is None or entree.get("comptes", 0) > meilleur.get("comptes", 0):
            meilleur = entree
    return meilleur


def verifier_fuites_hibp(session: requests.Session,
                        groups: dict[str, list[Article]],
                        reseau: bool = True) -> int:
    """Annote les articles dont la fuite est averee dans le registre, et rien d'autre.

    Mesure du 2 janvier 2027 : sur les revendications du jour (Prada, Cizhen, Zid, AnyDesk,
    Datadog, Zapier), aucune n'est au registre — elles restent des annonces. Les fuites
    averees, elles, y sont avec leur compte exact, qui remplace le chiffre du titre.
    """
    # En mode alerte, on ne relit pas le catalogue : 1,1 Mo toutes les heures pour annoter
    # trois lignes ne se justifie pas, et le rapport quotidien a deja rafraichi le registre.
    index = index_hibp(session) if reseau else (charger_index_hibp().get("entrees") or {})
    if not index:
        return 0
    marques = 0
    for articles in groups.values():
        for a in articles:
            if a.source == SOURCE_HIBP or a.fuite_verifiee:
                continue
            entree = _hibp_pour_article(a, index)
            if entree is None:
                continue
            a.fuite_verifiee = dict(entree)
            a.score += HIBP_BONUS
            a.severity = severity_badge(a.score)
            marques += 1
    for items in groups.values():
        items.sort(key=lambda x: (x.score, x.volume, x.date), reverse=True)
    log.info("%s: %d fuite(s) verifiee(s) dans le rapport", SOURCE_HIBP, marques)
    return marques


def collect_malwarebazaar(session: requests.Session, since: datetime,
                          seen: set[str] | None = None) -> tuple[list[Article], str | None]:
    """MalwareBazaar (abuse.ch) : une entrée de famille par fenêtre, alerte si très large.

    Lecture seule avec l'Auth-Key dédiée, POST HTTPS sans redirection et corps JSON borné.
    Aucun téléchargement d'échantillon. La fenêtre API de 168 h sert à la fois aux 24 h
    récentes (regroupement par signature) et à la référence des 6 jours précédents.
    Les familles dépassant MALWAREBAZAAR_MASS_MIN_SAMPLES détectés distincts en 24 h
    reçoivent un score au-dessus du seuil d'alerte : c'est un indicateur de distribution
    à grande échelle (et non un nombre de personnes infectées). Les champs fournis par les
    contributeurs ne sont jamais transformés en signaux de score ou en CVE/TTP.
    """
    jeton = _secret("ABUSECH_AUTH_KEY").strip()
    if not jeton:
        return [], None
    maintenant = datetime.now(timezone.utc)
    try:
        reponse = session.post(
            MALWAREBAZAAR_API,
            data={"query": "recent_detections", "hours": str(MALWAREBAZAAR_WINDOW_HOURS)},
            headers={"Auth-Key": jeton, "Accept": "application/json",
                     "User-Agent": USER_AGENT},
            timeout=TIMEOUT, stream=True, allow_redirects=False,
        )
        _verifier(reponse)
        code_http = int(getattr(reponse, "status_code", 0) or 0)
        if code_http != 200:
            fermer = getattr(reponse, "close", None)
            if callable(fermer):
                fermer()
            raise ValueError(f"HTTP {code_http}")
        donnees = _json_borne(reponse)
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_MALWAREBAZAAR, _raison_courte(exc))
        return [], f"{SOURCE_MALWAREBAZAAR}: {_raison_courte(exc)}"
    if not isinstance(donnees, dict):
        return [], f"{SOURCE_MALWAREBAZAAR}: format inattendu"
    statut = str(donnees.get("query_status") or "")
    if statut == "no_results":
        return [], None
    if statut != "ok":
        # N'affiche qu'un code documenté : une réponse hostile ne peut pas refléter la clé
        # ou un texte arbitraire dans le bandeau du rapport.
        code = statut if statut in {
            "no_api_key", "user_blacklisted", "illegal_hours", "http_post_expected",
        } else "api_error"
        if jeton.lower() in code.lower():
            code = "api_error"
        return [], f"{SOURCE_MALWAREBAZAAR}: {code}"
    lignes = donnees.get("data")
    if not isinstance(lignes, list):
        return [], f"{SOURCE_MALWAREBAZAAR}: format inattendu"

    def sans_jeton(valeur: str) -> str:
        """Retire la clé exacte et sa variante minuscule (un hash est en minuscules)."""
        return valeur.replace(jeton, "[masque]").replace(jeton.lower(), "[masque]")

    fin = maintenant + timedelta(minutes=5)
    debut_fenetre = maintenant - timedelta(hours=MALWAREBAZAAR_WINDOW_HOURS)
    debut_recent = maintenant - timedelta(hours=MALWAREBAZAAR_RECENT_HOURS)
    uniques: dict[str, tuple[datetime, str, str]] = {}
    for item in lignes[:MAX_MALWAREBAZAAR_RECORDS]:
        if not isinstance(item, dict):
            continue
        empreinte_brute = item.get("sha256_hash")
        signature_brute = item.get("signature")
        date_brute = item.get("first_seen")
        if not isinstance(empreinte_brute, str) or not isinstance(signature_brute, str):
            continue
        if not isinstance(date_brute, str):
            continue
        empreinte = empreinte_brute.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", empreinte) or jeton.lower() in empreinte:
            continue
        signature = " ".join(sans_jeton(signature_brute).split())[:80]
        if not signature:
            continue
        try:
            try:
                date_ = datetime.fromisoformat(date_brute.strip().replace("Z", "+00:00"))
            except ValueError:
                date_ = datetime.strptime(date_brute.strip(), "%Y-%m-%d %H:%M:%S UTC")
            if date_.tzinfo is None:
                date_ = date_.replace(tzinfo=timezone.utc)
            date_ = date_.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
        if date_ < debut_fenetre or date_ > fin:
            continue
        nom_brut = item.get("file_name")
        nom = (" ".join(sans_jeton(nom_brut).split())[:120]
               if isinstance(nom_brut, str) else "")
        # L'API ne devrait pas répéter un hash ; si elle le fait, l'occurrence la plus
        # récente (fenêtre récente) gagne, sans compter deux fois le même échantillon.
        precedent = uniques.get(empreinte)
        if precedent is None or date_ >= precedent[0]:
            uniques[empreinte] = (date_, signature, nom)

    familles: dict[str, dict] = {}
    for empreinte, (date_, signature, nom) in uniques.items():
        cle = signature.casefold()
        groupe = familles.setdefault(cle, {
            "recent": [], "prior": 0, "noms": set(), "affiches": {},
        })
        if date_ >= debut_recent:
            groupe["recent"].append((date_, empreinte, nom))
            if nom:
                groupe["noms"].add(nom)
            groupe["affiches"][signature] = groupe["affiches"].get(signature, 0) + 1
        else:
            groupe["prior"] += 1

    vus = set() if seen is None else seen
    classe: list[tuple[int, int, datetime, Article]] = []
    nombre_alertes = 0
    for cle, groupe in familles.items():
        recents = groupe["recent"]
        if not recents:
            continue
        nombre = len(recents)
        noms = groupe["noms"]
        distincts = len(noms)
        dernier = max(recents, key=lambda x: x[0])
        dernier_hash = dernier[1]
        affiche = max(groupe["affiches"].items(), key=lambda kv: (kv[1], kv[0]))[0]
        precedent = groupe["prior"]
        ratio = (nombre * 6 / precedent) if precedent else None
        masse = nombre >= MALWAREBAZAAR_MASS_MIN_SAMPLES
        if masse:
            score = (ALERT_THRESHOLD + min(10, (nombre - MALWAREBAZAAR_MASS_MIN_SAMPLES) // 20)
                     + min(2, distincts // 50))
            nombre_alertes += 1
            titre = (f"Mass distribution: {affiche} — "
                     f"{nombre} samples in 24 h")
        else:
            score = min(ALERT_THRESHOLD - 1,
                        SOURCE_WEIGHTS.get(SOURCE_MALWAREBAZAAR, 0) + nombre // 4)
            titre = f"MalwareBazaar: {affiche} — {nombre} samples in 24 h"
        if nombre == 1:
            titre = f"MalwareBazaar detection: {affiche}"
            lien = f"https://bazaar.abuse.ch/sample/{dernier_hash}/"
            detail = (
                "MalwareBazaar recent detection — family label from contributor metadata; "
                f"not proof of compromise. SHA-256: {dernier_hash}. "
                f"File: {dernier[2] or 'n/a'}."
            )
        else:
            semaine = maintenant.isocalendar()
            borne = (f"{semaine.year}-W{semaine.week:02d}" if ALERT_MODE
                     else maintenant.date().isoformat())
            # Clé de déduplication canonique : une variation de casse de la graphie
            # majoritaire ne doit pas recréer un lien ni une alerte dans la même semaine.
            lien = (f"https://bazaar.abuse.ch/browse/signature/"
                    f"{quote(cle, safe='')}/#secdailybrief-{borne}")
            if precedent:
                reference = (f"Prior 6-day average: {precedent / 6:.1f}/day; "
                             f"current volume ratio: {ratio:.1f}× baseline.")
            else:
                reference = "No prior detection in the previous 6 days (new family this week)."
            if masse:
                portee = (
                    f"MASS-IMPACT THRESHOLD reached: {nombre} >= "
                    f"{MALWAREBAZAAR_MASS_MIN_SAMPLES} distinct labelled samples in 24 h "
                    "— a broad-distribution proxy, NOT a count of infected people. "
                )
            else:
                portee = (f"Below mass-impact threshold ({nombre} < "
                          f"{MALWAREBAZAAR_MASS_MIN_SAMPLES} distinct labelled samples in 24 h). ")
            detail = (
                "MalwareBazaar family rollup — "
                f"{nombre} distinct labelled samples in the last 24 h; "
                f"{distincts} distinct file name(s); newest sample SHA-256: {dernier_hash}. "
                f"{reference} {portee}"
                "Family/file names are contributor metadata; not proof of compromise."
            )
        if lien in vus:
            continue
        article = Article(
            source=SOURCE_MALWAREBAZAAR, title=titre[:300], link=lien,
            date=dernier[0], category=DARKWEB, detail=detail, tags="",
            score=score, severity=severity_badge(score), volume=nombre, countries=(), stack=(),
            cves=(), ttps=(), actors=(), signaux_texte={},
        )
        classe.append((score, nombre, dernier[0], article))
    classe.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    articles = [x[3] for x in classe]
    log.info("%s: %d family/article entries from %d distinct samples (%d over mass threshold)",
             SOURCE_MALWAREBAZAAR, len(articles), len(uniques), nombre_alertes)
    return articles, None


def _texte_otx(valeur, limite: int, jeton: str) -> str:
    """Texte tiers OTX borne, sur une ligne, sans balises ni copie de la cle."""
    if not isinstance(valeur, str):
        return ""
    texte = html.unescape(_sans_balises(valeur))
    texte = texte.replace(jeton, "[masque]").replace(jeton.lower(), "[masque]")
    texte = "".join(c if c.isprintable() else " " for c in texte)
    texte = _normaliser_titre(texte)
    if len(texte) <= limite:
        return texte
    coupe = texte[:limite - 1].rstrip()
    if " " in coupe:
        coupe = coupe.rsplit(" ", 1)[0].rstrip()
    return coupe + "…"


def collect_fortiguard_ips(session: requests.Session, since: datetime,
                          seen: set[str] | None = None
                          ) -> tuple[list[Article], str | None]:
    """FortiGuard IPS : les signatures *critiques* ajoutees, ramenees a une CVE par article.

    Le flux ne raconte pas des vulnerabilites mais des mises a jour de signatures : chaque
    entree est un lot (« Newly Added (3) Fortinet.Fortianalyzer.CVE-2026-147577.Authentication
    .Bypass (Critical) … »). Seules les signatures ajoutees sont lues (jamais les
    « Modified »), seulement les critiques, et seulement les CVE de 2020 ou apres — le flux
    remonte jusqu'a CVE-2007 et cette traine ne dit rien de l'actualite. Mesure du
    2 janvier 2027 : 10 entrees, 54 597 octets, 137 mentions de CVE.

    Ce que la source dit n'est pas « voici une faille » — NVD, GitHub Advisory et VulnCheck le
    disent mieux — mais « l'editeur juge cette faille digne d'un blocage ». Poids fixe 2,
    jamais une alerte seule, et une seule page de flux : aucune pagination.
    """
    vus = set() if seen is None else seen
    try:
        reponse = fetch_feed(session, IPS_RSS_URL, plafond=IPS_MAX_RESPONSE)
        flux = feedparser.parse(reponse.donnees)
    except (requests.RequestException, ValueError, OSError) as exc:
        log.warning("%s: %s", SOURCE_IPS, _raison_courte(exc))
        return [], f"{SOURCE_IPS}: {_raison_courte(exc)}"
    entrees = list(getattr(flux, "entries", []) or [])
    if not entrees:
        return [], f"{SOURCE_IPS}: no entry"

    articles: list[Article] = []
    cves_retenues: set[str] = set()
    for entree in entrees:
        horodatage = entree.get("published_parsed") or entree.get("updated_parsed")
        date_ = None
        if horodatage:
            try:
                date_ = datetime(*horodatage[:6], tzinfo=timezone.utc)
            except (TypeError, ValueError):
                date_ = None
        if date_ is None or date_ < since:
            continue
        version = re.sub(r"\s+", " ", str(entree.get("title") or "")).strip()[:24]
        description = re.sub(r"<[^>]+>", " ", str(entree.get("description") or ""))
        description = re.sub(r"\s+", " ", html.unescape(description)).strip()
        # « Modified » ferme la liste des ajouts : une signature modifiee n'est pas une
        # nouveaute, et le flux melange les deux dans la meme description.
        ajouts = re.split(r"\bModified\b", description, maxsplit=1)[0]
        jetons = ajouts.replace("Newly Added", " ").replace(";", " ").split()
        signatures_critiques = 0
        for position, jeton in enumerate(jetons):
            trouve = _RE_IPS_SIGNATURE.match(jeton)
            if not trouve:
                continue
            cve = trouve.group("cve")
            try:
                if int(trouve.group("annee")) < IPS_ANNEE_MIN:
                    continue
            except ValueError:
                continue
            suivant = jetons[position + 1] if position + 1 < len(jetons) else ""
            gravite = _RE_IPS_GRAVITE.match(suivant)
            if not gravite or gravite.group(1).lower() != "critical":
                continue
            signatures_critiques += 1
            if cve in cves_retenues:
                continue
            lien = f"{IPS_RSS_URL}#{cve}"
            if lien in vus:
                continue
            produit = trouve.group("prefixe").replace("_", " ").replace(".", " ").strip()
            famille = trouve.group("type").replace(".", " ").strip()
            detail = (
                f"FortiGuard a ajoute une signature IPS critique pour {cve}"
                + (f" ({produit})" if produit else "")
                + (f", famille de detection {famille}" if famille else "")
                + (f", dans la mise a jour {version}" if version else "")
                + ". Ce n'est pas une divulgation : c'est le signe que l'editeur juge la "
                "faille exploitable. La reference reste NVD et l'avis de l'editeur.")
            score = SOURCE_WEIGHTS.get(SOURCE_IPS, 2)
            articles.append(Article(
                source=SOURCE_IPS,
                title=(f"{produit}: " if produit else "") + f"{cve} — signature IPS critique",
                link=lien, date=date_, category=ALERTS, detail=detail[:1200],
                tags="", score=score, severity=severity_badge(score),
                volume=signatures_critiques, countries=(), stack=(), cves=(cve,),
                ttps=(), actors=(), signaux_texte={},
            ))
            cves_retenues.add(cve)
            if len(articles) >= IPS_MAX_ARTICLES:
                break
        if len(articles) >= IPS_MAX_ARTICLES:
            break
    articles.sort(key=lambda a: (a.date, a.volume), reverse=True)
    log.info("%s: %d CVE critique(s) couverte(s) par de nouvelles signatures (%d entrees)",
             SOURCE_IPS, len(articles), len(entrees))
    return articles, None


def collect_otx_pulses(session: requests.Session, since: datetime,
                       seen: set[str] | None = None) -> tuple[list[Article], str | None]:
    """AlienVault OTX : pulses communautaires recents, lecture seule et non verifies.

    Mesure du 23 decembre 2026 : 6 pulses modifies sur 24 h pour 36 280 octets avec
    limit=20. Une seule page de 20 pulses (aucune pagination), réponse plafonnee a
    2 Mo (55 fois cette mesure). Seuls les pulses publics TLP white/clear sont retenus.
    Le titre, l'auteur, la description et les familles sont du texte tiers borne; aucun
    champ ne devient CVE, TTP, acteur, stack ou signal de score. Poids fixe 1 et source
    exclue de la selection d'alertes, meme si un enrichissement ajoutait des bonus plus
    tard. Le detail ne recopie pas les indicateurs eux-memes : seul leur nombre est dit.
    """
    jeton = _secret("OTX_API_KEY").strip()
    if not jeton:
        return [], None
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    since = since.astimezone(timezone.utc)
    maintenant = datetime.now(timezone.utc)
    params = {
        "limit": str(OTX_LIMIT),
        "page": "1",
        "modified_since": since.isoformat(timespec="seconds"),
    }
    try:
        reponse = _get_publique(
            session, OTX_API, https_seulement=True, refuser_redirections=True,
            headers={"X-OTX-API-KEY": jeton, "Accept": "application/json",
                     "User-Agent": USER_AGENT},
            params=params, timeout=TIMEOUT, stream=True,
        )
        _verifier(reponse)
        code_http = int(getattr(reponse, "status_code", 0) or 0)
        if code_http != 200:
            fermer = getattr(reponse, "close", None)
            if callable(fermer):
                fermer()
            raise ValueError(f"HTTP {code_http}")
        donnees = json.loads(_corps_borne(reponse, OTX_MAX_RESPONSE))
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_OTX, _raison_courte(exc))
        return [], f"{SOURCE_OTX}: {_raison_courte(exc)}"
    if not isinstance(donnees, dict):
        return [], f"{SOURCE_OTX}: format inattendu"
    lignes = donnees.get("results")
    if not isinstance(lignes, list):
        return [], f"{SOURCE_OTX}: format inattendu"

    vus = set() if seen is None else seen
    jeton_minuscule = jeton.lower()
    articles: list[Article] = []
    for pulse in lignes[:OTX_LIMIT]:
        if not isinstance(pulse, dict):
            continue
        identifiant = pulse.get("id")
        if not isinstance(identifiant, str) or not re.fullmatch(r"[0-9a-f]{24}", identifiant):
            continue
        # Une cle de 64 hex peut etre refletee en prefixe/suffixe de l'identifiant. Comme pour
        # un SHA-256 MalwareBazaar, on ecarte l'enregistrement avant de construire le lien :
        # le lien est rendu dans le HTML et le texte du rapport.
        if identifiant in jeton_minuscule or jeton_minuscule in identifiant:
            continue
        # Seuls les pulses publics et partageables TLP white/clear sont repris. Le champ
        # s'ecrit TLP dans activity et tlp dans subscribed : les deux formes sont lues.
        if pulse.get("public") not in (True, 1):
            continue
        tlp = pulse.get("TLP") or pulse.get("tlp") or ""
        if str(tlp).strip().lower() not in {"white", "clear"}:
            continue
        modifie = pulse.get("modified")
        if not isinstance(modifie, str):
            continue
        try:
            date_ = datetime.fromisoformat(modifie.strip().replace("Z", "+00:00"))
            if date_.tzinfo is None:
                date_ = date_.replace(tzinfo=timezone.utc)
            date_ = date_.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
        if date_ < since or date_ > maintenant + timedelta(minutes=5):
            continue
        titre = _texte_otx(pulse.get("name"), 300, jeton)
        if not titre:
            continue
        lien = f"{OTX_PULSE_URL}{identifiant}"
        if lien in vus:
            continue

        auteur = _texte_otx(pulse.get("author_name"), 80, jeton)
        description = _texte_otx(pulse.get("description"), 600, jeton)
        indicateurs = pulse.get("indicators")
        nombre_indicateurs = len(indicateurs) if isinstance(indicateurs, list) else 0
        familles: list[str] = []
        brutes = pulse.get("malware_families")
        if isinstance(brutes, list):
            for brute in brutes[:5]:
                famille = _texte_otx(brute, 80, jeton)
                if famille:
                    familles.append(famille)
        tronque = pulse.get("more_indicators") is True
        morceaux = [
            "AlienVault OTX community pulse — unverified, not proof of compromise.",
        ]
        if auteur:
            morceaux.append(f"Author: {auteur}.")
        morceaux.append(
            f"Indicators returned: {nombre_indicateurs}"
            + (" (truncated by OTX)." if tronque else "."))
        if familles:
            morceaux.append("Families claimed: " + ", ".join(familles) + ".")
        if description:
            morceaux.append("Summary: " + description)
        detail = " ".join(morceaux)[:1200]
        score = SOURCE_WEIGHTS.get(SOURCE_OTX, 1)
        articles.append(Article(
            source=SOURCE_OTX, title=titre, link=lien, date=date_, category=INTEL,
            detail=detail, tags="", score=score, severity=severity_badge(score),
            volume=nombre_indicateurs, countries=(), stack=(), cves=(), ttps=(),
            actors=(), signaux_texte={},
        ))
    articles.sort(key=lambda a: (a.score, a.volume, a.date), reverse=True)
    log.info("%s: %d pulse(s) retained (%d returned, limit %d)",
             SOURCE_OTX, len(articles), len(lignes), OTX_LIMIT)
    return articles, None


def _texte_vuldb(valeur, limite: int) -> str:
    """Texte du RSS VulDB : balises retirees, espaces normalises, borne."""
    if not isinstance(valeur, str):
        return ""
    texte = html.unescape(_sans_balises(valeur))
    texte = "".join(c if c.isprintable() else " " for c in texte)
    return _tronquer_resume(texte, limite)


def _lire_etat_vuldb() -> list[dict]:
    """Relit les CVE critiques deja vues; un etat corrompu repart vide sans tuer le run."""
    try:
        brut = json.loads(Path(VULDB_STATE_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, ValueError) as exc:
        log.warning("%s: etat illisible (%s), nouveau depart", SOURCE_VULDB, type(exc).__name__)
        return []
    if not isinstance(brut, dict) or brut.get("version") != VULDB_STATE_VERSION:
        return []
    entrees = brut.get("entries")
    if not isinstance(entrees, list):
        return []
    vues: dict[str, dict] = {}
    for item in entrees[:VULDB_STATE_MAX * 2]:
        if not isinstance(item, dict):
            continue
        lien = item.get("lien")
        if not isinstance(lien, str) or not re.fullmatch(
                r"https://vuldb\.com/vuln/\d+", lien):
            continue
        try:
            date_ = datetime.fromisoformat(str(item.get("date") or "").replace("Z", "+00:00"))
            if date_.tzinfo is None:
                date_ = date_.replace(tzinfo=timezone.utc)
            date_ = date_.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
        titre = _texte_vuldb(item.get("titre"), 300)
        resume = _texte_vuldb(item.get("resume"), 700)
        cves_brutes = item.get("cves")
        cves = tuple(sorted({
            str(c).upper() for c in (cves_brutes if isinstance(cves_brutes, list) else [])
            if isinstance(c, str) and re.fullmatch(r"CVE-\d{4}-\d{4,}", c.upper())
        }))
        if not titre or not cves:
            continue
        vues[lien] = {"titre": titre, "lien": lien, "date": date_.isoformat(),
                      "resume": resume, "cves": list(cves)}
    return list(vues.values())


def _article_vuldb(entree: dict) -> Article | None:
    """Construit l'article d'une entree en cache, ou None si le filtre stack l'ecarte."""
    try:
        date_ = datetime.fromisoformat(str(entree["date"]).replace("Z", "+00:00"))
        if date_.tzinfo is None:
            date_ = date_.replace(tzinfo=timezone.utc)
        date_ = date_.astimezone(timezone.utc)
    except (KeyError, ValueError, OverflowError):
        return None
    titre = _texte_vuldb(entree.get("titre"), 300)
    lien = str(entree.get("lien") or "")
    resume = _texte_vuldb(entree.get("resume"), 700)
    cves = tuple(c for c in entree.get("cves", []) if isinstance(c, str))
    if not titre or not cves or not re.fullmatch(r"https://vuldb\.com/vuln/\d+", lien):
        return None
    stack = detect_stack(f"{titre} {resume}")
    if VULDB_STACK_ONLY and not stack:
        return None
    # La licence est dans le nom de la source, donc visible dans chaque ligne du rapport
    # (HTML et texte) sans consommer le budget du resume de 240 caracteres.
    score = SOURCE_WEIGHTS.get(SOURCE_VULDB, 1)
    return Article(
        source=SOURCE_VULDB, title=titre, link=lien, date=date_, category=ALERTS,
        detail=("VulDB risk: critical. " + resume).strip(),
        tags="", score=score, severity=severity_badge(score), stack=stack,
        cves=cves, signaux_texte={},
    )


def collect_vuldb_critical(session: requests.Session, since: datetime,
                           seen: set[str] | None = None) -> tuple[list[Article], str | None]:
    """VulDB RSS recent, optionnel : seules les CVE Risk: critical sont gardees.

    Le flux (100 entrees, mesure 131 846 octets pour 1 h 28, 33 critical) ne couvre que
    quelques heures. Chaque passage, quotidien comme horaire en mode alerte, ajoute les
    nouvelles CVE critiques a ``vuldb_seen.json`` (72 h, 4000 entrees max). En mode alerte
    seules les nouvelles de ce passage sont rendues; le rapport quotidien relit tout le
    cache de sa fenetre, moins les liens deja dans ``seen``. Poids fixe 1, aucun signal
    textuel, jamais d'alerte seule. ``VULDB_STACK_ONLY`` restreint les articles rendus;
    le cache continue de memoriser toutes les CVE critiques vues. Attribution dans le nom
    de source : VulDB, CC BY-NC-SA 4.0.
    """
    if not VULDB_RSS_ENABLED:
        return [], None
    maintenant = datetime.now(timezone.utc)
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    since = since.astimezone(timezone.utc)
    erreur: str | None = None
    corps: bytes | None = None
    try:
        reponse = _get_publique(
            session, VULDB_RSS_URL, https_seulement=True, timeout=TIMEOUT, stream=True,
            headers={"Accept": _FEED_ACCEPT, "User-Agent": FEED_READER_UA},
        )
        _verifier(reponse)
        code = int(getattr(reponse, "status_code", 0) or 0)
        if code != 200:
            reponse.close()
            raise ValueError(f"HTTP {code}")
        corps = _lire_borne_ferme(reponse, VULDB_MAX_RESPONSE)
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_VULDB, _raison_courte(exc))
        erreur = f"{SOURCE_VULDB}: {_raison_courte(exc)}"
    entrees_flux = []
    if corps is not None:
        flux = feedparser.parse(corps)
        if not flux.entries and (flux.bozo or not flux.get("version")):
            log.warning("%s: flux illisible", SOURCE_VULDB)
            erreur = f"{SOURCE_VULDB}: flux illisible"
        else:
            entrees_flux = flux.entries[:VULDB_MAX_ITEMS]

    avant = _lire_etat_vuldb()
    limite_age = maintenant - timedelta(hours=VULDB_RETENTION_HOURS)
    # Les dates du cache sont deja normalisees en UTC.
    par_lien = {}
    for x in avant:
        date_ = _date_iso(x.get("date"))
        if date_ is not None and date_.tzinfo is not None and date_ >= limite_age:
            par_lien[str(x["lien"])] = x

    nouveaux: list[dict] = []
    for entree in entrees_flux:
        categories: dict[str, str] = {}
        for tag in entree.get("tags", []) or []:
            if not isinstance(tag, dict):
                continue
            terme = str(tag.get("term") or "")
            if ":" in terme:
                cle, valeur = terme.split(":", 1)
                categories[cle.strip().casefold()] = valeur.strip()
        if categories.get("risk", "").casefold() != "critical":
            continue
        lien = str(entree.get("link") or "").strip()
        if not re.fullmatch(r"https://vuldb\.com/vuln/\d+", lien) or lien in par_lien:
            continue
        when = getattr(entree, "published_parsed", None)
        if not when:
            continue
        try:
            date_ = datetime(*when[:6], tzinfo=timezone.utc)
        except (TypeError, ValueError, OverflowError):
            continue
        if date_ < limite_age or date_ > maintenant + timedelta(minutes=5):
            continue
        titre = _texte_vuldb(entree.get("title"), 300)
        resume = _texte_vuldb(entree.get("summary"), 700)
        cves = tuple(sorted(extract_cves(f"{titre} {resume}")))
        if not titre or not cves:
            continue
        entree_vue = {"titre": titre, "lien": lien, "date": date_.isoformat(),
                      "resume": resume, "cves": list(cves)}
        par_lien[lien] = entree_vue
        nouveaux.append(entree_vue)

    apres = sorted(par_lien.values(), key=lambda x: x.get("date", ""), reverse=True)
    apres = apres[:VULDB_STATE_MAX]
    if erreur is None and apres != avant:
        if not _write_json_atomic(
                VULDB_STATE_FILE, {"version": VULDB_STATE_VERSION, "entries": apres}):
            log.warning("%s: memoire des CVE vues non ecrite", SOURCE_VULDB)

    if erreur is not None:
        # Le cache deja accumule ne doit pas disparaitre avec le flux : le rapport
        # quotidien continue de le lire et rend l'erreur dans le bandeau. En alerte,
        # on ne rejoue pas d'anciens articles pendant la panne.
        a_rendre = [] if ALERT_MODE else apres
    elif ALERT_MODE:
        a_rendre = [x for x in nouveaux if str(x.get("lien")) in par_lien]
    else:
        a_rendre = apres
    articles: list[Article] = []
    vus = set() if seen is None else seen
    for entree in a_rendre:
        lien = str(entree.get("lien") or "")
        if lien in vus:
            continue
        date_ = _date_iso(entree.get("date"))
        if date_ is None or date_.tzinfo is None or date_ < since or date_ > maintenant + timedelta(minutes=5):
            continue
        article = _article_vuldb(entree)
        if article is not None:
            articles.append(article)
    articles.sort(key=lambda a: (a.date, a.title), reverse=True)
    log.info("%s: %d nouvelle(s) CVE critique(s), %d article(s) rendu(s), cache %d",
             SOURCE_VULDB, len(nouveaux), len(articles), len(apres))
    return articles, erreur


def collect_euvd(session: requests.Session, since: datetime):
    """Vulnerabilites europeennes exploitees (EUVD KEV, ENISA).

    /api/kev/dump rend le catalogue complet (1 783 entrees) avec cveId, euvdId, dateAdded et les
    sources : c'est l'equivalent europeen du KEV americain. On ne garde que les ajouts recents,
    comme pour CISA KEV. L'endpoint /api/lastvulnerabilities, lui, ne rend que quatre avis et
    beaucoup de severite moyenne : il n'apportait presque rien.
    """
    url = "https://euvdservices.enisa.europa.eu/api/kev/dump"
    try:
        response = session.get(url, timeout=TIMEOUT,
                               headers={"Accept": "application/json"}, stream=True)
        _verifier(response)
        entrees = json.loads(_lire_borne_ferme(response))
        if isinstance(entrees, dict):
            entrees = entrees.get("items") or entrees.get("data") or []
        if not isinstance(entrees, list):
            raise ValueError("invalid payload")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        log.warning("%s: %s", SOURCE_EUVD, exc)
        return [], f"{SOURCE_EUVD}: {_raison_courte(exc)}"

    articles = []
    # Le catalogue europeen reprend en grande partie celui de la CISA : ne garder que les CVE que
    # le KEV americain ne liste pas, sinon le mail affiche deux fois la meme faille.
    deja_connues = {str(v.get("cveID") or "").upper() for v in KEV_VULNS if isinstance(v, dict)}
    for v in entrees:
        if not isinstance(v, dict):
            continue
        try:
            date = datetime.strptime(str(v.get("dateAdded") or "")[:10], "%Y-%m-%d")
            date = date.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            continue
        if date < since:
            continue
        cve = str(v.get("cveId") or "").strip()
        euvd = str(v.get("euvdId") or "").strip()
        if not cve and not euvd:
            continue
        if cve and cve.upper() in deja_connues:
            continue
        etiquette = cve or euvd
        # Titre neutre volontairement : le bonus fixe ci-dessous remplace la detection textuelle,
        # exactement comme pour CISA KEV, pour ne pas declencher l'alerte immediate a chaque ajout.
        titre = f"{etiquette} — EUVD KEV (exploitation confirmée)"
        signaux = signaux_du_texte(titre)
        score = sum(signaux.values()) + 5
        sources = v.get("sources")
        articles.append(Article(
            source=SOURCE_EUVD,
            title=titre[:300],
            link=f"https://euvd.enisa.europa.eu/vulnerability/{euvd or cve}",
            date=date,
            category=ALERTS,
            detail=" · ".join(x for x in (
                f"EUVD {euvd}" if euvd else "",
                f"Sources : {', '.join(map(str, sources))[:120]}" if isinstance(sources, list) and sources else "",
            ) if x),
            score=score,
            severity=severity_badge(score),
            cves=(cve,) if cve else (),
            signaux_texte=signaux,
            exploitation_externe="confirmee",
        ))
    log.info("%s: %d new", SOURCE_EUVD, len(articles))
    return articles, None


# Editeurs interroges directement chez le NVD : equipements de bordure, logiciels d'entreprise et
# la gamme Proton, que l'employeur soit concerne ou non.
NVD_VENDORS = (
    "ivanti", "citrix", "netscaler", "sonicwall", "fortinet", "palo alto", "big-ip",
    "veeam", "juniper", "vmware", "moveit",
    # Produits suivis comme cibles mais sans flux : NVD est leur seul canal rapide.
    "confluence", "jira", "okta", "adobe", "oracle", "manageengine",
    "proton", "yahoo", "ibm", "qradar", "aspera", "avigilon",
)
NVD_VENDOR_MAX = 10   # par editeur : un produit charge ne doit plus cacher les autres
NVD_MAX = 100         # total par collecte


def collect_nvd_vendors(session: requests.Session, since: datetime):
    """CVE recentes des editeurs cibles, interrogees une par une chez le NVD.

    Le KEV ne liste qu'apres coup une exploitation confirmee, et les flux PSIRT ne couvrent que
    les editeurs qui publient un RSS : une requete par mot-cle editeur capte les nouveautes avant.
    """
    fin = datetime.now(timezone.utc)
    debut = since
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    entetes = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    pause = 0.7 if NVD_API_KEY else 6.5
    articles: list[Article] = []
    erreurs: list[str] = []

    for editeur in NVD_VENDORS:
        if len(articles) >= NVD_MAX:
            break
        # Sans keywordExactMatch, le NVD cherche les mots separement : « exchange server »
        # ramenait tout CVE contenant a la fois « exchange » et « server ».
        exact = "&keywordExactMatch" if " " in editeur else ""
        url = (f"{NVD_URL}?keywordSearch={quote(editeur)}{exact}"
               f"&pubStartDate={fmt(debut)}&pubEndDate={fmt(fin)}&resultsPerPage=50")
        try:
            # Meme regle que pour Ransomware.live : la cle NVD ne suit pas une redirection.
            response = session.get(url, timeout=30, headers=entetes, stream=True,
                                   allow_redirects=not entetes)
            if entetes and 300 <= response.status_code < 400:
                response.close()
                erreurs.append(f"{editeur}: redirection refusee (cle API non transmise)")
                continue
            _verifier(response)
            data = _json_borne(response)
        except (requests.RequestException, ValueError, AttributeError) as exc:
            erreurs.append(f"{editeur}: {_raison_courte(exc)}")
            continue
        gardes = 0
        for item in data.get("vulnerabilities", []):
            if gardes >= NVD_VENDOR_MAX or len(articles) >= NVD_MAX:
                break
            cve = item.get("cve") if isinstance(item, dict) else None
            if not isinstance(cve, dict):
                continue
            ident = str(cve.get("id") or "")
            if not ident:
                continue
            description = ""
            for d in cve.get("descriptions") or []:
                if isinstance(d, dict) and d.get("lang") == "en":
                    description = str(d.get("value") or "")
                    break
            try:
                date = datetime.strptime(str(cve.get("published") or "")[:19], "%Y-%m-%dT%H:%M:%S")
                date = date.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                continue
            if date < since:
                continue
            # La recherche NVD par mot-clé est floue : « oracle » ramenait un greffon WordPress
            # citant Oracle dans sa description. Le CPE tranche.
            produit_cpe = extract_product(cve)
            if produit_cpe and editeur.split()[0] not in produit_cpe:
                continue
            texte = f"{ident} {description}"
            cvss, _gravite = _cvss_du_cve(cve)
            signaux = signaux_du_texte(texte)
            score = sum(signaux.values())
            # La fiche NVD porte le CVSS : sans lui, une CVE 9.8 ne pesait que 2 points et
            # le second observateur (NVD) ne comptait que par sa presence (audit du 14/12).
            if cvss is not None:
                if cvss >= 9:
                    score += 3
                elif cvss >= 7:
                    score += 1
            articles.append(Article(
                source=SOURCE_NVD,
                title=f"{ident}: {description[:170]}"[:300],
                link=f"https://nvd.nist.gov/vuln/detail/{ident}",
                date=date,
                category=ALERTS,
                # « Éditeur interrogé » laissait croire que la CVE appartenait à cet éditeur :
                # la recherche NVD par mot-clé est floue, seuls les CPE vérifiés le prouvent.
                detail=(f"NVD search: {editeur} · product: {produit_cpe}"
                        if produit_cpe else f"NVD search: {editeur} (product not yet analysed)"),
                score=score,
                severity=severity_badge(score),
                cvss=cvss,
                cves=(ident,),
                signaux_texte=signaux,
            ))
            gardes += 1
        # 50 requetes par 30 s avec cle, 5 sans : cette pause couvre les deux cas.
        time.sleep(pause)

    if erreurs and not articles:
        return [], f"{SOURCE_NVD}: {'; '.join(erreurs[:2])}"
    log.info("%s: %d new", SOURCE_NVD, len(articles))
    if len(articles) >= NVD_MAX:
        log.info("NVD (éditeurs): plafond %d atteint, la suite au run suivant", NVD_MAX)
    return articles, None


def victim_key(title: str) -> str:
    """Cle de rapprochement entre les deux sources dark web.

    L'API ecrit « Astino Berhad — revendique par qilin », RansomLook « Astino Berhad By qilin » :
    deux libelles, un seul evenement, et surtout deux liens differents que le dedoublonnage par
    URL ne peut pas rapprocher.
    """
    t = title.lower()
    for sep in (" — revendiqué par ", " — claimed by ", " by "):
        if sep in t:
            t = t.split(sep)[0]
            break
    t = re.sub(r"^\[disclosed\]\s*", "", t)
    t = re.sub(r"[^a-z0-9@. ]", " ", t)
    return re.sub(r"\s+", " ", t).strip()


def dedupe_ransomware(results: list) -> list:
    """Ecarte les victimes RansomLook deja publiees par l'API Ransomware.live.

    La version de l'API est conservee : elle porte le pays, le secteur et un score plus eleve.
    Les victimes propres a RansomLook sont evidemment gardees.
    """
    connues = {victim_key(a.title) for articles, _ in results for a in articles
               if a.source == SOURCE_RANSOMWARE_API}
    if not connues:
        return results
    sortie = []
    for articles, err in results:
        sortie.append(([a for a in articles
                        if not (a.source == "RansomLook" and victim_key(a.title) in connues)], err))
    return sortie


def _date_iso(valeur) -> datetime | None:
    """Date ISO d'un champ VulnCheck, ou None : un champ absent ne doit pas perdre la source."""
    try:
        return datetime.fromisoformat(str(valeur).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _nom_vulncheck(entree: dict) -> str:
    """Nom lisible d'une entrée VulnCheck, sans le trou « ? ? ».

    VulnCheck laisse parfois ``vendorProject`` et ``product`` vides : le titre devenait
    « CVE-2026-110631: ? ? ». On prend alors la première proposition de
    ``shortDescription`` (« Komodo through 2.3.4 contains … » donne « Komodo through
    2.3.4 »), sinon ``vulnerabilityName``, sinon la description bornée. Rien d'inventé :
    c'est le texte de la source.
    """
    morceaux = [str(entree.get(cle) or "").strip() for cle in ("vendorProject", "product")]
    nom = " ".join(m for m in morceaux if m).strip()
    if nom:
        return nom
    description = str(entree.get("shortDescription") or "").strip()
    for marqueur in (" contains ", " allows ", " is vulnerable", " in ", ": "):
        position = description.find(marqueur)
        if 0 < position <= 90:
            return description[:position].strip()
    nom = str(entree.get("vulnerabilityName") or "").strip()
    if nom:
        return nom
    return description[:90].strip()


def collect_vulncheck_kev(session: requests.Session, since: datetime):
    """VulnCheck KEV : les exploitations que CISA n'a pas encore listees.

    Community gratuit, attribution obligatoire. Le catalogue est un zip derriere une URL
    pre-signee : le jeton ne part que vers l'API, jamais vers l'hote de stockage. Deux
    signaux retenus, pour ne pas noyer le rapport : canaries (exploitation observee) ou
    rancon connu. Les CVE deja dans CISA KEV sont ecartees, comme pour EUVD.
    """
    jeton = _secret("VULNCHECK_API_KEY").strip()
    if not jeton:
        return [], None
    try:
        reponse = _get_publique(
            session, VULNCHECK_URL, timeout=TIMEOUT, stream=True, https_seulement=True,
            headers={"Accept": "application/json",
                     "Authorization": f"Bearer {jeton}"})
        _verifier(reponse)
        meta = json.loads(_lire_borne_ferme(reponse))
        data = meta.get("data") if isinstance(meta, dict) else None
        if not data or not isinstance(data[0], dict) or not data[0].get("url"):
            raise ValueError("reponse de backup sans url")
        entree = data[0]
        # Mesure de l'API du 21 décembre 2026 : data[0].sha256 est présent, long de
        # 64 caractères hexadécimaux ; checksum n'existe pas. Une empreinte absente ou
        # mal formée ne déclenche donc pas le téléchargement de l'archive.
        empreinte = entree.get("sha256")
        if (not isinstance(empreinte, str)
                or not re.fullmatch(r"[0-9a-fA-F]{64}", empreinte.strip())):
            raise ValueError("empreinte sha256 absente ou invalide")
        expectative = empreinte.strip().lower()
        url_backup = str(entree["url"]).strip()
        if urlsplit(url_backup).scheme != "https":
            raise AdresseRefusee("url de backup non https")
        # URL pre-signee : aucune en-tete d'autorisation sur cette requete.
        reponse = _get_publique(session, url_backup, timeout=TIMEOUT, stream=True,
                                https_seulement=True)
        _verifier(reponse)
        archive = _lire_borne_ferme(reponse, TAILLE_MAX_VULNCHECK)
        if not hmac.compare_digest(hashlib.sha256(archive).hexdigest(), expectative):
            raise ValueError("empreinte du catalogue differente")
        with zipfile.ZipFile(io.BytesIO(archive)) as paquet:
            noms = paquet.namelist()
            nom = VULNCHECK_FICHIER if VULNCHECK_FICHIER in noms else next(
                (n for n in noms if n.endswith(".json")), None)
            if nom is None:
                raise ValueError("zip sans JSON")
            # Le plafond borne le telechargement ; la taille decompressee est une autre
            # porte, et `getinfo` la donne avant de lire.
            info_zip = paquet.getinfo(nom)
            # ZIP_BZIP2 et ZIP_LZMA sont decompresses sans longueur maximale par `zipfile` :
            # on ne les accepte pas. Pour STORED et DEFLATED, `read(n)` transmet n au
            # decompresseur, et la lecture reste bornee meme si `file_size` est falsifie.
            if info_zip.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError("compression zip non supportee")
            if info_zip.file_size > TAILLE_MAX_CATALOGUE:
                taille = info_zip.file_size
                log.warning("%s: catalogue decompresse trop volumineux (%d octets)",
                            SOURCE_VULNCHECK, taille)
                raise ValueError(f"catalogue decompresse trop volumineux ({taille} octets)")
            with paquet.open(nom) as flux_zip:
                brut_json = flux_zip.read(TAILLE_MAX_CATALOGUE + 1)
            if len(brut_json) > TAILLE_MAX_CATALOGUE:
                log.warning("%s: catalogue decompresse trop volumineux (plus de %d octets)",
                            SOURCE_VULNCHECK, TAILLE_MAX_CATALOGUE)
                raise ValueError("catalogue decompresse depasse le plafond")
            entrees = json.loads(brut_json)
        if not isinstance(entrees, list):
            raise ValueError("catalogue illisible")
    except (requests.RequestException, ValueError, OSError, zipfile.BadZipFile) as exc:
        log.warning("%s: %s", SOURCE_VULNCHECK, _raison_courte(exc))
        log.debug("%s: %r", SOURCE_VULNCHECK, exc)
        return [], f"{SOURCE_VULNCHECK}: {_raison_courte(exc)}"

    connues = {str(v.get("cveID") or "").upper() for v in KEV_VULNS if isinstance(v, dict)}
    # Fenetre plus large que celle du rapport : une entree datee de la veille a minuit
    # tomberait entre deux runs de 07:00 et ne serait jamais vue.
    depuis = min(since, datetime.now(timezone.utc) - timedelta(days=VULNCHECK_DAYS))
    articles = []
    for e in entrees:
        if not isinstance(e, dict):
            continue
        ajout = _date_iso(e.get("date_added"))
        if ajout is None or ajout < depuis:
            continue
        cves = tuple(str(c).strip().upper() for c in (e.get("cve") or []) if str(c).strip())
        if not cves or all(c in connues for c in cves):
            continue
        canaries = bool(e.get("reported_exploited_by_vulncheck_canaries"))
        rancon = e.get("knownRansomwareCampaignUse") == "Known"
        if not (canaries or rancon):
            continue
        cve = cves[0]
        link = f"https://nvd.nist.gov/vuln/detail/{cve}"
        nom = _nom_vulncheck(e)
        titre = (f"{cve}: {nom}" if nom else cve)[:300]
        description = e.get("shortDescription") or ""
        marques = [nom for nom, vrai in (("canaries", canaries), ("rancon", rancon)) if vrai]
        cisa = _date_iso(e.get("cisa_date_added"))
        avant = "hors CISA"
        if cisa is not None:
            jours = (cisa - ajout).days
            avant = f"VulnCheck {jours} j avant CISA" if jours > 0 else "dans CISA"
        detail = " · ".join([x for x in (f"ajouté au KEV le {ajout:%Y-%m-%d}", avant,
                                          ", ".join(marques),
                                          description or VULNCHECK_SANS_DESCRIPTION) if x])
        text = f"{titre} {description}"
        countries = detect_countries(text)
        tags = analyse_badges(text, countries)
        if rancon:
            tags = f"🔥 {tags}".strip()
        signaux = signaux_du_texte(text)
        score = sum(signaux.values()) + 5
        if rancon:
            score += 5
        if canaries:
            score += 2
        if KEV_ALWAYS_CRITICAL:
            score = max(score, CRITICAL_THRESHOLD)
        articles.append(
            Article(
                source=SOURCE_VULNCHECK,
                title=titre,
                link=link,
                date=ajout,
                category=ALERTS,
                detail=detail,
                tags=tags,
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=detect_stack(text),
                cves=tuple(sorted(extract_cves(titre) | extract_cves(description))),
                ttps=detect_ttps(text),
                actors=detect_actors(text),
                signaux_texte=signaux,
                exploitation_externe="confirmee",
                rancon_confirmee=rancon,
            )
        )
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("%s: %d new", SOURCE_VULNCHECK, len(articles))
    return _plafonner(articles, MAX_VULNCHECK, SOURCE_VULNCHECK), None


def collect_cisa_kev(session: requests.Session, seen: set[str]):
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        response = session.get(url, timeout=TIMEOUT, stream=True)
        _verifier(response)
        data = json.loads(_lire_borne_ferme(response))
        vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
        if not isinstance(vulns, list):
            raise ValueError("invalid vulnerabilities field")
    except (requests.RequestException, ValueError, AttributeError) as exc:
        vulns, age_s = _read_kev_cache_meta()
        if not vulns:
            log.warning("CISA KEV: %s", exc)
            return [], f"CISA KEV: {_raison_courte(exc)}"
        CACHE_FALLBACKS[SOURCE_KEV] = age_s
        log.warning("CISA KEV unavailable (%s): using local cache (%d entries)",
                    exc, len(vulns))
    else:
        CACHE_FALLBACKS.pop(SOURCE_KEV, None)
        if vulns:  # ne jamais écraser un cache valide avec une réponse vide
            _write_kev_cache(vulns)

    KEV_VULNS[:] = vulns  # catalogue complet : classement des fournisseurs + synchronisation de la base
    cutoff = (datetime.now(timezone.utc) - timedelta(days=KEV_DAYS)).date()
    articles = []
    for v in vulns:
        if not isinstance(v, dict):
            continue
        try:
            date = datetime.strptime(v["dateAdded"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except (KeyError, TypeError, ValueError):
            continue
        if date.date() < cutoff:
            continue
        cve = str(v.get("cveID") or "unknown CVE")
        link = f"https://nvd.nist.gov/vuln/detail/{cve}"
        if not IGNORE_SEEN and link in seen:
            continue
        title = f"{cve}: {v.get('vendorProject', '?')} {v.get('product', '?')}"[:300]
        description = v.get("shortDescription") or ""
        # L'échéance fédérale de remédiation est l'information la plus actionnable du KEV : elle
        # passe en tête du détail, sinon le résumé la repousse hors de l'extrait du mail.
        detail = description
        echeance = str(v.get("dueDate") or "").strip()
        if echeance:
            try:
                jour = datetime.strptime(echeance, "%Y-%m-%d").strftime("%d/%m/%Y")
            except ValueError:
                jour = echeance
            detail = f"échéance CISA : {jour} · {description}"
        elif v.get("cwes"):
            classes = ", ".join(str(c) for c in list(v["cwes"])[:2])
            detail = f"{classes} · {description}"
        text = f"{title} {description}"
        countries = detect_countries(text)
        tags = analyse_badges(text, countries)
        signaux = signaux_du_texte(text)
        score = sum(signaux.values()) + 5
        rancon = v.get("knownRansomwareCampaignUse") == "Known"
        if rancon:
            tags = f"🔥 {tags}".strip()
            score += 5
        if KEV_ALWAYS_CRITICAL:
            score = max(score, CRITICAL_THRESHOLD)
        articles.append(
            Article(
                source=SOURCE_KEV,
                title=title,
                link=link,
                date=date,
                category=ALERTS,
                detail=detail,
                tags=tags,
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=detect_stack(text),
                cves=tuple(sorted(extract_cves(title) | extract_cves(description))),
                ttps=detect_ttps(text),
                actors=detect_actors(text),
                signaux_texte=signaux,
                exploitation_externe="confirmee",
                rancon_confirmee=rancon,
            )
        )
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    log.info("CISA KEV: %d new", len(articles))
    return _plafonner(articles, MAX_KEV, "CISA KEV"), None


def _read_metasploit_cache() -> set[str]:
    try:
        data = json.loads(Path(METASPLOIT_CACHE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return set()
    if not isinstance(data, dict):
        return set()
    cves = data.get("cves", [])
    return {str(c).upper() for c in cves} if isinstance(cves, list) else set()


def _write_metasploit_cache(cves: set[str]) -> None:
    _write_json_atomic(
        METASPLOIT_CACHE_FILE,
        {"fetched_at": datetime.now(timezone.utc).isoformat(),
         "count": len(cves), "cves": sorted(cves)},
    )


def collect_metasploit_cves(session: requests.Session):
    """Signale les CVE qui viennent de recevoir un module Metasploit.

    La liste de la source est cumulative (plus de trois mille CVE depuis 1999) : l'information
    n'est pas son contenu mais sa différence avec la veille précédente. Un module public marque
    le passage du simple PoC au stade armé, souvent avant l'inscription au KEV.
    """
    try:
        response = session.get(METASPLOIT_URL, timeout=TIMEOUT, stream=True)
        _verifier(response)
        texte = _lire_borne_ferme(response).decode("utf-8", "replace")
    except requests.RequestException as exc:
        log.warning("%s: %s", SOURCE_METASPLOIT, exc)
        return [], f"{SOURCE_METASPLOIT}: {_raison_courte(exc)}"

    actuels = {m.group(0).upper() for m in RE_CVE.finditer(texte)}
    if not actuels:
        return [], f"{SOURCE_METASPLOIT}: liste vide"

    connus = _read_metasploit_cache()
    # Premier passage : on enregistre la base sans publier trois mille lignes d'un coup.
    if not connus:
        _write_metasploit_cache(actuels)
        log.info("%s: base de %d CVE enregistrée", SOURCE_METASPLOIT, len(actuels))
        return [], None

    nouveaux = sorted(actuels - connus)
    # Union : si la source tronque sa liste un jour, on ne perd pas la mémoire des CVE connues.
    _write_metasploit_cache(connus | actuels)

    articles = []
    for cve in nouveaux[:METASPLOIT_MAX]:
        titre = f"{cve}: Metasploit module published"
        signaux = signaux_du_texte(titre)
        score = sum(signaux.values()) + 6
        articles.append(
            Article(
                source=SOURCE_METASPLOIT,
                title=titre,
                link=f"https://nvd.nist.gov/vuln/detail/{cve}",
                date=datetime.now(timezone.utc),
                category=ALERTS,
                detail="Public exploit module added to Metasploit",
                score=score,
                severity=severity_badge(score),
                cves=(cve,),
                signaux_texte=signaux,
                exploitation_externe="poc",
            )
        )
    log.info("%s: %d new", SOURCE_METASPLOIT, len(articles))
    return articles, None


def fetch_mirage_stats(session: requests.Session) -> dict[str, tuple[int, int]]:
    """Tentatives observées par les pots de miel OffSeq, indexées par CVE.

    Ce n'est pas une source d'articles mais un enrichissement : le KEV dit qu'une faille est
    exploitée, ce flux dit à quel point elle est scannée. Renvoie un dictionnaire vide en cas
    d'échec, sans jamais faire tomber la collecte.
    """
    try:
        response = session.get(MIRAGE_URL, timeout=20, stream=True)
        _verifier(response)
        lignes = _lire_borne_ferme(response).decode("utf-8", "replace").splitlines()
    except (requests.RequestException, ValueError, OSError) as exc:
        log.warning("Mirage feed: %s", exc)
        return {}

    stats: dict[str, tuple[int, int]] = {}
    for ligne in lignes[1:]:
        colonnes = ligne.split(",")
        if len(colonnes) < 5:
            continue
        cve = colonnes[0].strip().upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            tentatives, sources = int(colonnes[3]), int(colonnes[4])
        except ValueError:
            continue
        stats[cve] = (tentatives, sources)
    log.info("Mirage feed: %d CVE enrichies", len(stats))
    return stats


#: Plates-formes ou le premier segment du chemin designe un canal, pas un article.
_SOCIAUX = {"t.me", "github.com", "www.github.com", "x.com", "twitter.com", "bsky.app"}


def _source_key(source: str) -> str:
    """Cle stable d'une source de sighting : le canal ou le media, jamais le billet.

    Trois formes coexistent : `https://t.me/poxek/6482` (un canal), `Telegram/<id>` (un
    libelle) et l'URL d'un article. Compter l'URL entiere compterait chaque billet ; compter
    l'hote seul ecraserait tous les canaux Telegram en un. Sur une plateforme, l'hote et le
    premier segment donnent le canal (`t.me/poxek`, `github.com/<depot>`) ; ailleurs, l'hote
    suffit, puisque deux articles du meme media ne sont qu'une source. Un libelle garde sa
    valeur, sauf la date finale qu'un flux peut y coller.
    """
    source = (source or "").strip()
    source = re.sub(r"\s*[-–]\s*\(\d{4}-\d{2}-\d{2}\)\s*$", "", source)
    if "//" in source:
        morceaux = urlsplit(source)
        hote = morceaux.netloc.lower()
        chemin = morceaux.path.strip("/")
        premier = chemin.split("/")[0] if chemin else ""
        if hote == "bsky.app" and premier == "profile" and len(chemin.split("/")) > 2:
            return f"{hote}/profile/{chemin.split('/')[1]}"
        if premier.startswith("@") or hote in _SOCIAUX:
            return f"{hote}/{premier}" if premier else hote
        return hote
    return source[:60]


def _circl_sightings(session: requests.Session, type_sighting: str,
                     jours: int) -> dict[str, list]:
    """Sightings d'un type donne, par CVE : (nombre, derniere date, hotes sources)."""
    depuis = (datetime.now(timezone.utc) - timedelta(days=jours)).strftime("%Y-%m-%d")
    lignes: list = []
    for page in range(1, 4):
        try:
            response = session.get(CIRCL_URL, timeout=TIMEOUT, stream=True,
                                   params={"type": type_sighting, "date_from": depuis,
                                           "per_page": 1000, "page": page})
            _verifier(response)
            donnees = _json_borne(response)
        except Exception as exc:      # noqa: BLE001 - un enrichissement ne casse pas le run
            log.warning("CIRCL sightings (%s): %s", type_sighting, exc)
            break
        page_lignes = donnees.get("data") if isinstance(donnees, dict) else None
        if not isinstance(page_lignes, list) or not page_lignes:
            break
        lignes.extend(page_lignes)
        if len(page_lignes) < 1000:
            break

    stats: dict[str, list] = {}
    for ligne in lignes:
        if not isinstance(ligne, dict):
            continue
        cve = str(ligne.get("vulnerability") or ligne.get("vuln_id") or "").upper()
        if not cve.startswith("CVE-"):
            continue
        creation = str(ligne.get("creation_timestamp") or "")[:10]
        entree = stats.setdefault(cve, [set(), ""])
        entree[1] = max(entree[1], creation)
        source = str(ligne.get("source") or "")
        if source:
            entree[0].add(_source_key(source))
    return stats


def fetch_cvelistv5_delta(session: requests.Session) -> dict[str, str]:
    """Descriptions CNA des CVE du dernier delta officiel, cache par release."""
    reponse = _get_publique(session, CVE_LIST_V5_API, https_seulement=True, timeout=20, stream=True)
    try:
        if reponse.status_code != 200:
            raise ValueError(f"CVEListV5 API HTTP {reponse.status_code}")
        release = _json_borne(reponse)
    finally:
        reponse.close()
    tag = str(release.get("tag_name") or "")
    if not re.fullmatch(r"cve_\d{4}-\d{2}-\d{2}_\d{4}Z", tag):
        raise ValueError("CVEListV5: tag de release inattendu")
    cache = Path(CVE_LIST_V5_CACHE_FILE)
    try:
        ancien = json.loads(cache.read_text(encoding="utf-8"))
        if ancien.get("tag") == tag and isinstance(ancien.get("records"), dict):
            return {str(k): str(v) for k, v in ancien["records"].items() if isinstance(v, str)}
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        log.debug("CVEListV5 : cache illisible, delta recalcule (%s)", type(exc).__name__)
    actifs = [a for a in release.get("assets") or [] if isinstance(a, dict)]
    delta = next((a for a in actifs if re.fullmatch(
        r"\d{4}-\d{2}-\d{2}_delta_CVEs_at_\d{4}Z\.zip", str(a.get("name") or ""))), None)
    if delta is None:
        raise ValueError("CVEListV5: delta absent de la release")
    digest = str(delta.get("digest") or "")
    url = str(delta.get("browser_download_url") or "")
    morceaux = urlsplit(url)
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest) or not (
            morceaux.scheme == "https" and morceaux.netloc == "github.com"
            and morceaux.path.startswith("/CVEProject/cvelistV5/releases/download/")):
        raise ValueError("CVEListV5: actif delta invalide")
    reponse = _get_publique(session, url, https_seulement=True, timeout=30, stream=True)
    try:
        if reponse.status_code != 200:
            raise ValueError(f"CVEListV5 delta HTTP {reponse.status_code}")
        donnees = _lire_borne_ferme(reponse, CVE_LIST_V5_MAX_ZIP)
    finally:
        reponse.close()
    if "sha256:" + hashlib.sha256(donnees).hexdigest() != digest:
        raise ValueError("CVEListV5: empreinte du delta differente")
    records: dict[str, str] = {}
    with zipfile.ZipFile(io.BytesIO(donnees)) as archive:
        infos = archive.infolist()
        if len(infos) > CVE_LIST_V5_MAX_FICHES or sum(i.file_size for i in infos) > CVE_LIST_V5_MAX_JSON:
            raise ValueError("CVEListV5: delta trop volumineux")
        total_lu = 0
        for info in infos:
            trouve = re.fullmatch(r"deltaCves/(CVE-\d{4}-\d{4,})\.json", info.filename)
            if not trouve:
                raise ValueError("CVEListV5: entree de delta inattendue")
            # ZIP_BZIP2 et ZIP_LZMA se decompressent sans longueur maximale par zipfile :
            # on ne les accepte pas. Pour STORED et DEFLATED, `read(n)` transmet n au
            # decompresseur : la lecture reste bornee meme si `file_size` est falsifie.
            # Le plafond porte aussi sur le total des octets reellement lus.
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise ValueError("CVEListV5: compression zip non supportee")
            budget = CVE_LIST_V5_MAX_JSON - total_lu
            if info.file_size > budget:
                raise ValueError("CVEListV5: fiche trop volumineuse")
            with archive.open(info) as flux:
                brut = flux.read(budget + 1)
            if len(brut) > budget:
                raise ValueError("CVEListV5: fiche trop volumineuse")
            total_lu += len(brut)
            fiche = json.loads(brut)
            meta = fiche.get("cveMetadata") or {}
            if str(meta.get("state") or "").upper() == "REJECTED":
                continue
            cna = (fiche.get("containers") or {}).get("cna") or {}
            descriptions = [d for d in cna.get("descriptions") or [] if isinstance(d, dict)]
            texte = next((str(d.get("value") or "") for d in descriptions
                          if str(d.get("lang") or "").lower().startswith("en")), "")
            if not texte and descriptions:
                texte = str(descriptions[0].get("value") or "")
            texte = _normaliser_titre(texte)
            if texte:
                records[trouve.group(1)] = texte[:700]
    _write_json_atomic(cache, {"version": 1, "tag": tag, "sha256": digest,
                               "records": records})
    log.info("CVEListV5: delta %s, %d description(s) CNA", tag, len(records))
    return records


def enrich_with_cvelistv5(groups: dict[str, list[Article]], records: dict[str, str],
                          sources_par_cve: dict[str, set[str]] | None = None) -> int:
    """Complete une description absente des seules CVE deja corroborees par >= 2 sources.

    CVEListV5 est une donnee de reference, pas un editeur : son enregistrement ne doit ni
    creer une ligne, ni promouvoir une CVE isolee. Les scores sont captures avant/apres et
    un ecart inattendu est signale ; cette fonction ne modifie que ``detail``.

    ``sources_par_cve`` vient des resultats bruts, avant ``group_articles`` : une source
    repliee dans ``also_covered`` reste une source ayant parle de la CVE. Sans ce
    dictionnaire, les sources sont deduites de ``groups`` (appel direct, tests).
    """
    if sources_par_cve is None:
        sources_par_cve = {}
        for items in groups.values():
            for article in items:
                for cve in article.cves:
                    sources_par_cve.setdefault(cve, set()).add(article.source)
    before: dict[int, int] = {}
    for items in groups.values():
        for article in items:
            before[id(article)] = article.score
    enrichis = 0
    for items in groups.values():
        for article in items:
            if article.detail.strip():
                continue
            for cve in article.cves:
                if len(sources_par_cve.get(cve, ())) < 2:
                    continue
                if records.get(cve):
                    article.detail = records[cve]
                    enrichis += 1
                    break
    changed = [id(article) for items in groups.values() for article in items
               if article.score != before[id(article)]]
    if changed:
        log.warning("CVEListV5: %d score(s) modifie(s) par l'enrichissement (inattendu)", len(changed))
    if enrichis:
        log.info("CVEListV5: %d article(s) enrichi(s)", enrichis)
    return enrichis


def _enrichir_cvelistv5_si_actif(session: requests.Session,
                                  groups: dict[str, list[Article]],
                                  sources_par_cve: dict[str, set[str]] | None = None) -> int:
    """Point d’entree optionnel : aucune panne du service n’empeche le rapport."""
    if not CVE_LIST_V5_ENABLED:
        return 0
    try:
        return enrich_with_cvelistv5(groups, fetch_cvelistv5_delta(session), sources_par_cve)
    except Exception as exc:  # noqa: BLE001 - donnee de reference optionnelle
        log.warning("CVEListV5: enrichissement ignore (%s)", type(exc).__name__)
        return 0


class CirclStats(dict):
    """Resultats CIRCL par CVE ; ``exploitation_confirmee`` porte les CVE d'operateur."""

    def __init__(self) -> None:
        super().__init__()
        self.exploitation_confirmee: set[str] = set()

    def __eq__(self, autre: object) -> bool:
        """Deux CirclStats comparent aussi les CVE d'exploitation confirmees."""
        if isinstance(autre, CirclStats):
            return (
                dict.__eq__(self, autre)
                and self.exploitation_confirmee == autre.exploitation_confirmee
            )
        if isinstance(autre, dict):
            return not self.exploitation_confirmee and dict.__eq__(self, autre)
        return NotImplemented

    def __ne__(self, autre: object) -> bool:
        return not self == autre


def _circl_operateur(source_key: str) -> bool:
    """Vrai pour une source d'exploitation operateur, pas un billet social."""
    cle = str(source_key or "").strip().lower()
    return (cle.startswith("the shadowserver (honeypot/exploited-vulnerabilities)")
            or cle == "vulnerability.circl.lu")


def fetch_circl_sightings(session: requests.Session,
                         jours: int = 7) -> dict[str, tuple[int, int, str]]:
    """Sightings d'exploitation et de PoC public recents, par CVE.

    Enrichissement, pas une source : le KEV dit qu'une faille est exploitee, ce flux dit
    combien de fois, quand, par combien de sources (Shadowserver, CIRCL KEV, rapports
    sociaux), et si un PoC public existe. Lecture publique, sans jeton. Un type en echec
    rend un dictionnaire vide pour lui, sans toucher a l'autre.
    """
    exploites = _circl_sightings(session, "exploited", jours)
    pocs = _circl_sightings(session, "published-proof-of-concept", jours)
    resultat = CirclStats()
    for cve, (hotes, _jour) in exploites.items():
        if any(_circl_operateur(hote) for hote in hotes):
            resultat.exploitation_confirmee.add(cve)
    for cve in set(exploites) | set(pocs):
        hotes, jour = exploites.get(cve, [set(), ""])
        hotes_poc, jour_poc = pocs.get(cve, [set(), ""])
        resultat[cve] = (len(hotes), len(hotes_poc), max(jour, jour_poc))
    return resultat


def enrich_with_circl(groups: dict[str, list[Article]],
                      stats: dict[str, tuple[int, int, str]]) -> int:
    """Ajoute les sightings CIRCL (exploitations et PoC publics) au detail des articles.

    Aucune ligne n'est ajoutee : seule la ligne de detail existante gagne le contexte.
    """
    if not stats:
        return 0
    confirmees = getattr(stats, "exploitation_confirmee", set())
    enrichis = 0
    for articles in groups.values():
        for article in articles:
            detail_ajoute = False
            for cve in article.cves:
                info = stats.get(cve.upper())
                if not info:
                    continue
                nb_expl, nb_poc, dernier = info
                if cve.upper() in confirmees:
                    article.circl_exploitation_confirmee = True
                if nb_poc:
                    article.circl_poc = True
                morceaux = []
                if nb_expl:
                    morceaux.append(f"CIRCL : {nb_expl} source(s) d'exploitation")
                if nb_poc:
                    morceaux.append(f"PoC public : {nb_poc} source(s)")
                if not morceaux:
                    continue
                if not detail_ajoute:
                    texte = f"{cve} : " + " · ".join(morceaux)
                    if dernier:
                        texte += f", derniere observation le {dernier}"
                    article.detail = f"{article.detail} · {texte}" if article.detail else texte
                    enrichis += 1
                    detail_ajoute = True
    if enrichis:
        log.info("CIRCL sightings: %d article(s) enrichi(s)", enrichis)
    return enrichis


def enrich_with_mirage(groups: dict[str, list[Article]],
                       stats: dict[str, tuple[int, int]]) -> int:
    """Ajoute la télémétrie OffSeq au détail des articles citant une CVE concernée.

    Retourne le nombre d'articles enrichis. Aucune ligne n'est ajoutée au rapport : seule la
    ligne de détail existante gagne le contexte.
    """
    if not stats:
        return 0
    enrichis = 0
    for articles in groups.values():
        for article in articles:
            for cve in article.cves:
                info = stats.get(cve.upper())
                if not info:
                    continue
                tentatives, sources = info
                texte = f"{tentatives:,} attempts · {sources} sources (OffSeq honeypots)"
                article.detail = f"{article.detail} · {texte}" if article.detail else texte
                enrichis += 1
                break
    if enrichis:
        log.info("Mirage feed: %d article(s) enrichi(s)", enrichis)
    return enrichis


#: Pages de l'API Advisory deja lues dans ce passage. Deux sources differentes
#: (GitHub Advisory et la CNA Patchstack) lisent exactement les memes pages : sans ce cache,
#: la seconde doublerait les appels et le quota horaire de l'API. Les listes ne sont lues,
#: jamais modifiees, par les collecteurs.
_GHSA_MEMO: dict[tuple, list] = {}


def _github_advisories(session: requests.Session, url: str, parametres: dict,
                       entetes: dict) -> list:
    """Une page de l'API Advisory ; leve si le format n'est pas celui attendu."""
    # Le jeton fait partie de la cle : passer de l'acces anonyme a l'acces authentifie change
    # les en-tetes envoyes, donc ce qui est en cache ne vaut plus pour l'appel suivant.
    cle = (bool(GITHUB_TOKEN), url, tuple(sorted(parametres.items())))
    if cle in _GHSA_MEMO:
        return _GHSA_MEMO[cle]
    r = session.get(url, params=parametres, timeout=TIMEOUT, headers=entetes, stream=True)
    _verifier(r)
    data = _json_borne(r)
    if not isinstance(data, list):
        raise ValueError("unexpected format")
    _GHSA_MEMO[cle] = data
    return data


def _github_jours(since: datetime) -> list[str]:
    """Les jours UTC de la fenetre, du plus ancien au plus recent."""
    jour = since.astimezone(timezone.utc).date()
    fin = datetime.now(timezone.utc).date()
    jours: list[str] = []
    while jour <= fin:
        jours.append(jour.isoformat())
        jour += timedelta(days=1)
    return jours


def collect_github_advisories(session: requests.Session, since: datetime):
    """GitHub Advisory Database (API) : complète les flux RSS pour l'open source."""
    url = "https://api.github.com/advisories"
    # Sans jeton, l'API plafonne a 60 requetes par heure et par IP — or les runners GitHub Actions
    # partagent leurs plages d'adresses : la source disparaissait alors dans le bandeau d'erreurs.
    entetes = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        entetes["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    # Une seule page de 100 ne couvrait que les avis les plus recents : le 30 octobre,
    # CVE-2026-93680 (publiee la veille a 18:31) etait derriere la page. La pagination par
    # jour, bornee par MAX_GITHUB_COLLECT, couvre toute la fenetre.
    data: list = []
    erreurs: list[str] = []
    echecs_suite = 0
    limite_atteinte = False
    # Sans jeton, l'API anonyme plafonne a 60 requetes/heure : une seule page par jour, plus
    # une requete dediee aux critiques — sur une journee a 500 avis, ce sont eux qui comptent.
    pages_max = GITHUB_PAGES_PER_DAY if GITHUB_TOKEN else 1
    filtres: list[dict] = []
    for jour in _github_jours(since):
        filtres.append({"published": jour})
        if not GITHUB_TOKEN:
            filtres.append({"published": jour, "severity": "critical"})
    for filtre in filtres:
        for page in range(1, pages_max + 1):
            parametres = {"per_page": 100, "page": page, **filtre}
            try:
                lot = _github_advisories(session, url, parametres, entetes)
            except (requests.RequestException, ValueError) as exc:
                erreurs.append(f"{filtre['published']} page {page} : {_raison_courte(exc)}")
                texte_exc = str(exc)
                if "403" in texte_exc or "429" in texte_exc:
                    # Limite atteinte : insister ne ferait qu'empirer le quota.
                    limite_atteinte = True
                    break
                echecs_suite += 1
                if echecs_suite >= 3:
                    break
                continue
            echecs_suite = 0
            if not lot:
                break
            data.extend(lot)
            if len(lot) < 100 or len(data) >= MAX_GITHUB_COLLECT:
                break
        if limite_atteinte or len(data) >= MAX_GITHUB_COLLECT:
            break
    if not data and erreurs:
        log.warning("GitHub Advisory: %s", erreurs[0])
        return [], f"GitHub Advisory: {erreurs[0]}"
    if erreurs:
        log.info("GitHub Advisory: %d page(s) en echec", len(erreurs))
    articles = []
    vus: set[str] = set()
    for adv in data:
        if not isinstance(adv, dict):
            continue
        try:
            date = datetime.fromisoformat(str(adv.get("published_at", "")).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            continue
        if date < since:
            continue
        link = adv.get("html_url") or ""
        if not link.startswith("https://"):
            continue
        if link in vus:
            continue                    # la requete malware peut recouper la liste generale
        vus.add(link)
        cve = adv.get("cve_id") or ""
        ghsa = adv.get("ghsa_id") or ""
        identifier = cve or ghsa or "GHSA"
        summary = adv.get("summary") or "GitHub advisory"
        title = f"{identifier}: {summary}"[:300]
        cvss = _valeur_cvss(adv.get("cvss"))
        severity = (adv.get("severity") or "").lower()
        score = 4
        gravite_externe = 0
        if severity == "critical":
            score += 5
            gravite_externe = 5
        elif severity == "high":
            score += 3
            gravite_externe = 3
        elif severity == "moderate":
            score += 1
            gravite_externe = 1
        if isinstance(cvss, (int, float)) and cvss >= 9:
            score += 2
        score += SOURCE_WEIGHTS.get(SOURCE_GITHUB, 0)
        cves = extract_cves(summary)
        if cve:
            cves.add(str(cve).upper())
        text = f"{title} {summary}"
        # GitHub tronque `summary` à ~120 caractères. La description, souvent complète,
        # fournit le résumé court affiché par le rapport ; on la borne ici et le rendu
        # applique le plafond public de 240 caractères. Si elle manque, le résumé reste le
        # repli d'origine.
        description = adv.get("description")
        resume_source = (description if isinstance(description, str) and description.strip()
                         else str(summary))
        detail = " ".join(resume_source.split())[:1600]
        signaux = signaux_du_texte(text)
        countries = detect_countries(text)
        articles.append(
            Article(
                source=SOURCE_GITHUB,
                title=title,
                link=link,
                date=date,
                category=ALERTS,
                detail=detail,
                tags=analyse_badges(text, countries),
                score=score,
                severity=severity_badge(score),
                countries=countries,
                stack=detect_stack(text),
                cves=tuple(sorted(cves)),
                ttps=detect_ttps(text),
                actors=detect_actors(text),
                cvss=cvss,
                signaux_texte=signaux,
                gravite_externe=gravite_externe,
                contexte_score=4,
            )
        )
    # Les critiques d'abord : le plafond de conservation ne doit pas noyer une CVE 9.8.
    articles.sort(key=lambda a: (a.severity == "🔴", a.score, a.date), reverse=True)
    log.info("GitHub Advisory: %d new", len(articles))
    gardees = _plafonner(articles, MAX_GITHUB_ADVISORIES, "GitHub Advisory")
    if erreurs:
        # Une page perdue est une couverture partielle : le bandeau doit le dire, pas un log INFO.
        log.warning("GitHub Advisory: %d page(s) en echec", len(erreurs))
        return gardees, f"GitHub Advisory: {len(erreurs)} page(s) en echec"
    return gardees, None


def _cites_patchstack(avis: dict) -> bool:
    """L'avis renvoie a la base Patchstack : signature d'un avis ecrit par cette CNA.

    L'API Advisory rend `references` en liste d'URL nues ; les charges deplacees (et la
    version GraphQL) y mettent des objets `{"url": …}`. Les deux formes sont lues : s'en
    tenir aux objets rendait le filtre muet sur l'API reelle, constate le 2 janvier 2027.
    """
    for reference in avis.get("references") or []:
        url = reference.get("url") if isinstance(reference, dict) else reference
        if PATCHSTACK_MOTIF in str(url or "").lower():
            return True
    return False


def _charger_cna_patchstack() -> dict[str, bool]:
    """CVE dont le CNA a deja ete verifie ; un cache corrompu repart vide."""
    try:
        brut = json.loads(Path(PATCHSTACK_CACHE_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        log.warning("%s: cache CNA illisible (%s), nouveau depart",
                    SOURCE_PATCHSTACK, type(exc).__name__)
        return {}
    if not isinstance(brut, dict) or brut.get("version") != PATCHSTACK_CACHE_VERSION:
        return {}
    entrees = brut.get("cna")
    if not isinstance(entrees, dict):
        return {}
    return {str(cle).upper(): valeur
            for cle, valeur in list(entrees.items())[:PATCHSTACK_CACHE_MAX * 2]
            if isinstance(valeur, bool)}


def _enregistrer_cna_patchstack(cache: dict[str, bool]) -> None:
    """Garde les PATCHSTACK_CACHE_MAX dernieres verifications, les plus recentes d'abord."""
    if len(cache) > PATCHSTACK_CACHE_MAX:
        for cle in list(cache)[:len(cache) - PATCHSTACK_CACHE_MAX]:
            del cache[cle]
    if not _write_json_atomic(PATCHSTACK_CACHE_FILE,
                              {"version": PATCHSTACK_CACHE_VERSION, "cna": cache}):
        log.warning("%s: cache CNA non ecrit", SOURCE_PATCHSTACK)


def _cna_est_patchstack(session: requests.Session, cve: str, cache: dict[str, bool]) -> bool:
    """Vrai si l'API CVE attribue la CVE a Patchstack.

    Une panne repond « non » : l'avis reste alors a GitHub Advisory, qui le livre avec le
    meme lien. Aucune donnee n'est perdue, seule l'attribution attend le passage suivant.
    """
    if cve in cache:
        return cache[cve]
    try:
        reponse = _get_publique(session, PATCHSTACK_CNA_API + cve,
                                https_seulement=True, timeout=15)
        try:
            if reponse.status_code != 200:
                raise ValueError(f"CVE API HTTP {reponse.status_code}")
            fiche = _json_borne(reponse)
        finally:
            reponse.close()
    except Exception as exc:  # noqa: BLE001 - verification optionnelle, jamais bloquante
        log.info("%s: CNA de %s non verifie (%s), avis laisse a GitHub Advisory",
                 SOURCE_PATCHSTACK, cve, _raison_courte(exc))
        return False
    meta = fiche.get("cveMetadata") if isinstance(fiche, dict) else None
    nom = str((meta or {}).get("assignerShortName") or "").strip()
    est_patchstack = nom.lower() == "patchstack"
    cache[cve] = est_patchstack
    return est_patchstack


def _article_patchstack(avis: dict, since: datetime) -> Article | None:
    """Traduit un avis de la CNA Patchstack en Article, ou None s'il est hors fenetre."""
    try:
        date = datetime.fromisoformat(str(avis.get("published_at", "")).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if date < since:
        return None
    link = avis.get("html_url") or ""
    if not link.startswith("https://"):
        return None
    cve = avis.get("cve_id") or ""
    ghsa = avis.get("ghsa_id") or ""
    summary = avis.get("summary") or "Patchstack advisory"
    title = f"{cve or ghsa or 'CVE'}: {summary}"[:300]
    cvss = _valeur_cvss(avis.get("cvss"))
    severity = (avis.get("severity") or "").lower()
    gravite_externe = 0
    score = 4
    if severity == "critical":
        score += 5
        gravite_externe = 5
    elif severity == "high":
        score += 3
        gravite_externe = 3
    elif severity == "moderate":
        score += 1
        gravite_externe = 1
    if isinstance(cvss, (int, float)) and cvss >= 9:
        score += 2
    score += SOURCE_WEIGHTS.get(SOURCE_PATCHSTACK, 0)
    cves = extract_cves(summary)
    if cve:
        cves.add(str(cve).upper())
    text = f"{title} {summary}"
    description = avis.get("description")
    resume_source = (description if isinstance(description, str) and description.strip()
                     else str(summary))
    return Article(
        source=SOURCE_PATCHSTACK,
        title=title,
        link=link,
        date=date,
        category=ALERTS,
        detail=" ".join(resume_source.split())[:1600],
        tags=analyse_badges(text, detect_countries(text)),
        score=score,
        severity=severity_badge(score),
        countries=detect_countries(text),
        stack=detect_stack(text),
        cves=tuple(sorted(cves)),
        ttps=detect_ttps(text),
        actors=detect_actors(text),
        cvss=cvss,
        signaux_texte=signaux_du_texte(text),
        gravite_externe=gravite_externe,
        contexte_score=4,
    )


def collect_patchstack_cna(session: requests.Session, since: datetime):
    """Avis ecrits par la CNA Patchstack, sans cle d'API.

    Patchstack n'offre ni flux ni API gratuite, mais ses avis sont des CVE reprises par
    GitHub Advisory et citant patchstack.com/database. On relit donc les pages Advisory
    (memoisees : aucun appel ni quota en plus) et on confirme le CNA aupres de l'API CVE.
    """
    url = "https://api.github.com/advisories"
    entetes = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        entetes["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    cache = _charger_cna_patchstack()
    pages_max = GITHUB_PAGES_PER_DAY if GITHUB_TOKEN else 1
    data: list = []
    erreurs: list[str] = []
    for jour in _github_jours(since):
        for page in range(1, pages_max + 1):
            try:
                lot = _github_advisories(
                    session, url, {"per_page": 100, "page": page, "published": jour}, entetes)
            except (requests.RequestException, ValueError) as exc:
                erreurs.append(f"{jour} page {page} : {_raison_courte(exc)}")
                break               # les pages suivantes sont derriere celle-ci
            if not lot:
                break
            data.extend(lot)
            if len(lot) < 100 or len(data) >= MAX_GITHUB_COLLECT:
                break
        if len(data) >= MAX_GITHUB_COLLECT:
            break
    articles: list[Article] = []
    vus: set[str] = set()
    confirmations = 0
    for avis in data:
        if not isinstance(avis, dict) or not _cites_patchstack(avis):
            continue
        cve = str(avis.get("cve_id") or "").upper()
        if not cve:
            continue                # sans CVE, le CNA ne peut pas etre confirme
        if cve not in cache:
            if confirmations >= PATCHSTACK_CNA_MAX:
                continue            # attribution differee au passage suivant
            confirmations += 1
        if not _cna_est_patchstack(session, cve, cache):
            continue
        article = _article_patchstack(avis, since)
        if article is None or article.link in vus:
            continue
        vus.add(article.link)
        articles.append(article)
    _enregistrer_cna_patchstack(cache)
    articles.sort(key=lambda a: (a.severity == "🔴", a.score, a.date), reverse=True)
    log.info("%s: %d new", SOURCE_PATCHSTACK, len(articles))
    gardees = _plafonner(articles, MAX_PATCHSTACK_ADVISORIES, SOURCE_PATCHSTACK)
    if erreurs and not gardees:
        log.warning("%s: %s", SOURCE_PATCHSTACK, erreurs[0])
        return gardees, f"{SOURCE_PATCHSTACK}: {erreurs[0]}"
    return gardees, None


def _charger_etat_cve_list() -> dict:
    """Etat du collecteur : dernier commit traite et CVE deja retenues."""
    try:
        brut = json.loads(Path(CVE_LIST_STATE_FILE).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        log.warning("%s: etat illisible (%s), nouveau depart", SOURCE_CVE_LIST, type(exc).__name__)
        return {}
    if not isinstance(brut, dict) or brut.get("version") != CVE_LIST_STATE_VERSION:
        return {}
    vus = brut.get("vus")
    return {
        "sha": str(brut.get("sha") or ""),
        "horodatage": str(brut.get("horodatage") or ""),
        "vus": [str(x) for x in vus[:CVE_LIST_STATE_MAX * 2]] if isinstance(vus, list) else [],
    }


def _enregistrer_etat_cve_list(sha: str, vus: list[str]) -> None:
    if len(vus) > CVE_LIST_STATE_MAX:
        vus = vus[-CVE_LIST_STATE_MAX:]
    if not _write_json_atomic(CVE_LIST_STATE_FILE, {
            "version": CVE_LIST_STATE_VERSION, "sha": sha,
            "horodatage": datetime.now(timezone.utc).isoformat(), "vus": vus}):
        log.warning("%s: etat non ecrit", SOURCE_CVE_LIST)


def _cve_list_cvss(conteneur: dict) -> float:
    """Meilleur score CVSS de la fiche, toutes versions confondues ; 0 si aucun."""
    meilleur = 0.0
    for metrique in conteneur.get("metrics") or []:
        if not isinstance(metrique, dict):
            continue
        for valeur in metrique.values():
            if isinstance(valeur, dict):
                score = valeur.get("baseScore")
                if isinstance(score, (int, float)) and not isinstance(score, bool):
                    meilleur = max(meilleur, float(score))
    return meilleur


#: Noms de metriques CVE 5.x vers l'etiquette lisible affichee dans le rapport.
_CVE_VERSIONS = {"cvssV4_0": "v4.0", "cvssV3_1": "v3.1", "cvssV3_0": "v3.0", "cvssV2_0": "v2.0"}
_VERSIONS_ORDRE = ("v4.0", "v3.1", "v3.0", "v2.0")


def _cve_list_versions(conteneur: dict) -> dict[str, float]:
    """Scores CVSS par version declaree dans la fiche (« v4.0 », « v3.1 »…)."""
    versions: dict[str, float] = {}
    for metrique in conteneur.get("metrics") or []:
        if not isinstance(metrique, dict):
            continue
        for nom, etiquette in _CVE_VERSIONS.items():
            valeur = metrique.get(nom)
            if isinstance(valeur, dict):
                score = valeur.get("baseScore")
                if isinstance(score, (int, float)) and not isinstance(score, bool):
                    versions[etiquette] = max(versions.get(etiquette, 0.0), float(score))
    return versions


#: Valeurs qui remplacent un editeur inconnu dans les fiches CVE : elles n'apprennent rien.
_CVE_EDITEURS_VIDES = {"n/a", "na", "n.a.", "unknown", "none", "-", "_", "?", "null"}


def _cve_list_valeur(brut) -> str:
    """Un champ de fiche CVE en texte propre : entites HTML decodees, espaces normalises."""
    return " ".join(html.unescape(str(brut or "")).split())


def _cve_list_produit(conteneur: dict) -> str | None:
    """« editeur produit » du premier composant affecte, ou None.

    Le rapport n'affichait le produit que lorsque le NVD avait deja ingere la CVE : une fiche
    fraiche (Bouncy Castle, 2 janvier 2027) sortait donc sans produit. L'enregistrement CVE le
    porte des la publication, gratuitement.
    """
    for affecte in conteneur.get("affected") or []:
        if not isinstance(affecte, dict):
            continue
        editeur = _cve_list_valeur(affecte.get("vendor"))
        produit = _cve_list_valeur(affecte.get("product"))
        if editeur.casefold() in _CVE_EDITEURS_VIDES:
            editeur = ""
        if produit.casefold() in _CVE_EDITEURS_VIDES:
            produit = ""
        libelle = f"{editeur} {produit}".strip().lower()
        if not libelle:
            continue
        # Un nom de plugin WordPress peut faire 120 caracteres : au-dela de 80 il pousse la
        # ligne du rapport hors de l'ecran et n'ajoute rien a l'identification.
        return libelle if len(libelle) <= 80 else libelle[:79].rstrip(" ,;:-") + "\u2026"
    return None


def _cve_list_texte(conteneur: dict) -> str:
    """Tout ce qui peut signaler le perimetre : titre, descriptions, produits, references."""
    morceaux = [str(conteneur.get("title") or "")]
    for description in conteneur.get("descriptions") or []:
        if isinstance(description, dict):
            morceaux.append(str(description.get("value") or ""))
    for affecte in conteneur.get("affected") or []:
        if isinstance(affecte, dict):
            morceaux.append(f"{affecte.get('vendor') or ''} {affecte.get('product') or ''}")
    for reference in conteneur.get("references") or []:
        if isinstance(reference, dict):
            morceaux.append(str(reference.get("url") or ""))
    return " ".join(morceaux)


def _cve_list_retenue(texte: str, cvss: float) -> bool:
    """Tri a l'entree : gravite suffisante, ou perimetre cite, ou mot-cle surveille.

    Sans ce tri, la CVE List ajouterait ~269 fiches par jour (mesure du 2 janvier 2027),
    dont l'essentiel est de la petite vulnerabilite d'editeur. Le plancher CVSS de 7 en
    garde ~94 ; les mots-cles rattrapent ce qui compte pour ce projet meme quand le score
    est bas — c'est le cas de l'exemple du jour, Bouncy Castle a 4.6.
    """
    if cvss >= CVE_LIST_CVSS_MIN:
        return True
    if detect_stack(texte):
        return True
    minuscule = texte.lower()
    return any(mot in minuscule for mot in CVE_LIST_MOTS_CLES)


def _cve_list_article(cve_id: str, fiche: dict) -> Article | None:
    """Traduit une fiche CVE 5.x en Article, ou None si elle est inexploitable."""
    meta = fiche.get("cveMetadata") if isinstance(fiche, dict) else None
    if not isinstance(meta, dict):
        return None
    conteneur = (fiche.get("containers") or {}).get("cna")
    if not isinstance(conteneur, dict):
        return None
    try:
        date = datetime.fromisoformat(
            str(meta.get("datePublished") or meta.get("dateUpdated") or "").replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    descriptions = [str(d.get("value") or "") for d in conteneur.get("descriptions") or []
                    if isinstance(d, dict) and str(d.get("lang") or "").lower().startswith("en")]
    description = max(descriptions, key=len) if descriptions else ""
    titre = " ".join(str(conteneur.get("title") or description or "CVE").split())
    produits = ", ".join(
        f"{a.get('vendor') or '?'} {a.get('product') or ''}".strip()
        for a in conteneur.get("affected") or [] if isinstance(a, dict))[:300]
    cvss = _cve_list_cvss(conteneur)
    versions = _cve_list_versions(conteneur)
    if cvss >= 9:
        gravite, gravite_externe = "critical", 5
    elif cvss >= 7:
        gravite, gravite_externe = "high", 3
    elif cvss >= 4:
        gravite, gravite_externe = "moderate", 1
    else:
        gravite, gravite_externe = "low", 0
    score = 4 + gravite_externe + (2 if cvss >= 9 else 0)
    score += SOURCE_WEIGHTS.get(SOURCE_CVE_LIST, 0)
    texte = _cve_list_texte(conteneur)
    countries = detect_countries(texte)
    detail = " ".join(x for x in (description, f"Affected: {produits}" if produits else "") if x)
    return Article(
        source=SOURCE_CVE_LIST,
        title=f"{cve_id}: {titre}"[:300],
        link=f"https://www.cve.org/CVERecord?id={cve_id}",
        date=date,
        category=ALERTS,
        detail=detail[:1600] or titre[:1600],
        tags=analyse_badges(texte, countries),
        score=score,
        severity=severity_badge(score),
        countries=countries,
        stack=detect_stack(texte),
        cves=(cve_id,),
        ttps=detect_ttps(texte),
        actors=detect_actors(texte),
        cvss=cvss or None,
        cvss_versions=versions,
        product=_cve_list_produit(conteneur),
        signaux_texte=signaux_du_texte(texte),
        gravite_externe=gravite_externe,
        contexte_score=4,
    )


def _cve_list_parent(commit: dict) -> str:
    """SHA du parent d'un commit, ou chaine vide si la reponse ne le donne pas."""
    parents = (commit.get("parents") if isinstance(commit, dict) else None) or []
    if parents and isinstance(parents[0], dict):
        sha = str(parents[0].get("sha") or "")
        if re.fullmatch(r"[0-9a-f]{40}", sha):
            return sha
    return ""


def _cve_list_commits(session: requests.Session, entetes: dict,
                      depuis: str) -> list[dict]:
    """Commits du depot, du plus recent au plus ancien, bornes par CVE_LIST_PAGES."""
    commits: list[dict] = []
    for page in range(1, CVE_LIST_PAGES + 1):
        reponse = session.get(CVE_LIST_COMMITS_API, headers=entetes, stream=True, timeout=TIMEOUT,
                              params={"per_page": 100, "page": page, "since": depuis})
        _verifier(reponse)
        lot = _json_borne(reponse)
        if not isinstance(lot, list):
            raise ValueError("format de commits inattendu")
        commits.extend(c for c in lot if isinstance(c, dict))
        if len(lot) < 100:
            break
    return commits


def _cve_list_fichiers(session: requests.Session, entetes: dict, sha: str) -> list[tuple[str, str]]:
    """(CVE, chemin) des fiches ajoutees par un commit."""
    reponse = session.get(f"{CVE_LIST_COMMITS_API}/{sha}", headers=entetes,
                          stream=True, timeout=TIMEOUT)
    _verifier(reponse)
    detail = _json_borne(reponse)
    fichiers: list[tuple[str, str]] = []
    for entree in (detail.get("files") if isinstance(detail, dict) else None) or []:
        chemin = str((entree or {}).get("filename") or "")
        trouve = re.fullmatch(r"cves/\d{4}/\d+xxx/(CVE-\d{4}-\d+)\.json", chemin)
        if trouve:
            fichiers.append((trouve.group(1).upper(), chemin))
    return fichiers


def collect_cve_list(session: requests.Session, since: datetime):
    """Nouvelles CVE de la CVE List, filtrees a l'entree.

    Le premier passage amorce : il memorise la tete du depot et ne publie rien. Les suivants
    ne lisent que les commits posterieurs, ce qui rend le cout horaire negligeable (mesure du
    2 janvier 2027 : un commit toutes les 16 minutes, souvent une seule fiche).
    """
    entetes = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        entetes["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    etat = _charger_etat_cve_list()
    connu = etat.get("sha") or ""
    depuis = etat.get("horodatage") or since.astimezone(timezone.utc).isoformat()
    try:
        commits = _cve_list_commits(session, entetes, depuis)
    except (requests.RequestException, ValueError) as exc:
        log.warning("%s: %s", SOURCE_CVE_LIST, _raison_courte(exc))
        return [], f"{SOURCE_CVE_LIST}: {_raison_courte(exc)}"
    if not commits:
        log.info("%s: 0 new", SOURCE_CVE_LIST)
        return [], None
    tete = str(commits[0].get("sha") or "")
    if not connu:
        _enregistrer_etat_cve_list(tete, list(etat.get("vus") or []))
        log.info("%s: amorcage, tete %s memorisee sans rien publier", SOURCE_CVE_LIST, tete[:8])
        return [], None
    nouveaux: list[dict] = []
    tronque = False
    for commit in commits:
        if str(commit.get("sha") or "") == connu:
            break
        nouveaux.append(commit)
        if len(nouveaux) >= CVE_LIST_COMMITS_MAX:
            tronque = True
            break
    if not nouveaux:
        _enregistrer_etat_cve_list(tete, list(etat.get("vus") or []))
        log.info("%s: 0 new", SOURCE_CVE_LIST)
        return [], None
    vus = list(etat.get("vus") or [])
    connus = set(vus)
    erreurs: list[str] = []
    articles: list[Article] = []
    #: Commit dont la lecture a echoue, le plus recent rencontre. Sans cela l'etat avancait
    #: jusqu'a la tete et les CVE de ce commit etaient perdues pour de bon — une panne reseau
    #: d'une seconde devenait un trou definitif.
    echec: dict | None = None
    for commit in nouveaux:
        sha = str(commit.get("sha") or "")
        try:
            fichiers = _cve_list_fichiers(session, entetes, sha)
        except (requests.RequestException, ValueError) as exc:
            erreurs.append(_raison_courte(exc))
            echec = echec or commit
            continue
        for cve_id, chemin in fichiers:
            if cve_id in connus:
                continue
            try:
                reponse = _get_publique(session, CVE_LIST_RAW.format(sha=sha, chemin=chemin),
                                        https_seulement=True, timeout=TIMEOUT)
                try:
                    if reponse.status_code != 200:
                        raise ValueError(f"raw HTTP {reponse.status_code}")
                    fiche = _json_borne(reponse)
                finally:
                    reponse.close()
            except Exception as exc:  # noqa: BLE001 - une fiche illisible n'arrete pas les autres
                erreurs.append(_raison_courte(exc))
                echec = echec or commit
                continue
            conteneur = (fiche.get("containers") or {}).get("cna") if isinstance(fiche, dict) else None
            if not isinstance(conteneur, dict):
                continue
            if not _cve_list_retenue(_cve_list_texte(conteneur), _cve_list_cvss(conteneur)):
                connus.add(cve_id)          # écarte définitivement, sans peser sur l'état
                continue
            article = _cve_list_article(cve_id, fiche)
            if article is None:
                continue
            connus.add(cve_id)
            vus.append(cve_id)
            articles.append(article)
            if len(articles) >= CVE_LIST_MAX:
                tronque = True
                break
        if len(articles) >= CVE_LIST_MAX:
            break
    # Etat : la tete du depot, sauf troncature ou echec de lecture — on ne pretend jamais avoir
    # lu ce qu'on n'a pas lu. Le point de reprise est le parent du plus ancien travail non fait :
    # celui de la troncature quand elle a eu lieu (il est forcement plus ancien), sinon celui du
    # commit dont la lecture a echoue.
    nouveau_sha = tete
    if tronque and nouveaux:
        parent = _cve_list_parent(nouveaux[-1])
        if parent:
            nouveau_sha = parent
            log.warning("%s: arret sur plafond, reprise au commit %s", SOURCE_CVE_LIST, parent[:8])
    elif echec is not None:
        parent = _cve_list_parent(echec)
        if parent:
            nouveau_sha = parent
            log.warning("%s: lecture incomplete, reprise au commit %s",
                        SOURCE_CVE_LIST, parent[:8])
    _enregistrer_etat_cve_list(nouveau_sha, vus)
    articles.sort(key=lambda a: (a.score, a.date), reverse=True)
    gardees = _plafonner(articles, CVE_LIST_MAX, SOURCE_CVE_LIST)
    log.info("%s: %d new (%d commit(s) lus)", SOURCE_CVE_LIST, len(gardees), len(nouveaux))
    if erreurs and not gardees:
        return gardees, f"{SOURCE_CVE_LIST}: {erreurs[0]}"
    return gardees, None


def top_vendors(vulns: list[dict], today: str, days: int = VENDORS_DAYS,
                n: int = VENDORS_N) -> list[dict]:
    """Fournisseurs avec le plus de failles ajoutées au KEV sur `days` jours.

    Compare au classement des `days` précédents : ▲ (monte), ▼ (descend), = (stable), 🆕 (absent avant).
    Attention : ce sont des vulnérabilités EXPLOITÉES (entrées KEV), pas un nombre d'attaques."""
    now = datetime.fromisoformat(today).date()
    end = now.isoformat()
    start = (now - timedelta(days=days)).isoformat()
    start_previous = (now - timedelta(days=2 * days)).isoformat()

    names: dict[str, str] = {}          # clé insensible à la casse -> graphie d'affichage
    current: Counter = Counter()
    previous: Counter = Counter()
    for v in vulns:
        if not isinstance(v, dict):
            continue
        d = str(v.get("dateAdded", ""))
        name = str(v.get("vendorProject", "")).strip() or "?"
        key = name.casefold()
        if start <= d <= end:
            current[key] += 1
        elif start_previous <= d < start:
            previous[key] += 1
        else:
            continue
        names.setdefault(key, name)

    def rank(counter: Counter) -> list[str]:
        return [k for k, _ in sorted(counter.items(), key=lambda kv: (-kv[1], names[kv[0]].casefold()))]

    previous_rank = {k: i for i, k in enumerate(rank(previous), 1)}
    result = []
    for position, key in enumerate(rank(current)[:n], 1):
        if key not in previous_rank:
            arrow = "🆕"
        elif previous_rank[key] > position:
            arrow = "▲"
        elif previous_rank[key] < position:
            arrow = "▼"
        else:
            arrow = "="
        result.append({"vendor": names[key], "count": current[key],
                       "previous": previous.get(key, 0), "arrow": arrow})
    return result


# --- Enrichissement : EPSS (FIRST) et CVSS (NVD) -----------------------------
_EPSS_CACHE: dict[str, float] | None = None


def _load_epss_bulk(session: requests.Session) -> dict[str, float]:
    """Télécharge le CSV quotidien EPSS (une requête, tous les scores)."""
    try:
        r = session.get(EPSS_CSV_URL, timeout=60, stream=True)
        _verifier(r)
        donnees = decompresser_borne(_lire_borne_ferme(r), plafond=TAILLE_MAX_EPSS)
        with io.TextIOWrapper(io.BytesIO(donnees), encoding="utf-8-sig",
                              newline="") as stream:
            rows = (line for line in stream if not line.startswith("#"))
            result: dict[str, float] = {}
            for row in csv.DictReader(rows):
                try:
                    result[str(row["cve"]).upper()] = float(row["epss"])
                except (KeyError, TypeError, ValueError):
                    continue
            return result
    except (requests.RequestException, OSError, ValueError, KeyError) as exc:
        log.warning("EPSS (CSV) unavailable: %s", exc)
        return {}


def fetch_epss(session: requests.Session, cves: list[str]) -> dict[str, float]:
    """EPSS = probabilité (0 à 1) qu'une CVE soit exploitée dans les 30 prochains jours.

    Utilise le CSV quotidien (usage recommandé pour du bulk), avec repli sur l'API CVE par CVE.
    """
    global _EPSS_CACHE
    if _EPSS_CACHE is None:
        _EPSS_CACHE = _load_epss_bulk(session)
    if _EPSS_CACHE:
        result = {c: _EPSS_CACHE[c] for c in cves if c in _EPSS_CACHE}
        log.info("EPSS: %d/%d CVE filled (CSV)", len(result), len(cves))
        return result

    result = {}
    for i in range(0, len(cves), 50):
        batch = cves[i:i + 50]
        try:
            r = session.get(f"{EPSS_URL}?cve={','.join(batch)}", timeout=20, stream=True)
            _verifier(r)
            for row in _json_borne(r).get("data", []):
                try:
                    result[str(row["cve"]).upper()] = float(row["epss"])
                except (KeyError, TypeError, ValueError):
                    continue
        except (requests.RequestException, ValueError, AttributeError) as exc:
            log.warning("EPSS (API) unavailable: %s", exc)
            break
    log.info("EPSS: %d/%d CVE filled (API)", len(result), len(cves))
    return result


def extract_cvss(cve_json: dict) -> float | None:
    metrics = cve_json.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            score = (m.get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def extract_product(cve_json: dict) -> str | None:
    """Éditeur et produit visés, lus dans le premier CPE du NVD.

    Un titre Sploitus dit « CVE-2023-25157 exploit » et rien d'autre ; la réponse NVD contient
    déjà « cpe:2.3:a:apache:ofbiz:… », donc l'information ne coûte aucune requête de plus.
    """
    for configuration in cve_json.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                morceaux = str(match.get("criteria") or "").split(":")
                if len(morceaux) > 4:
                    editeur, produit = morceaux[3], morceaux[4]
                    if editeur not in ("", "*", "-") and produit not in ("", "*", "-"):
                        return f"{editeur} {produit}".replace("_", " ").strip()
    return None


def fetch_cvss(session: requests.Session, cve: str) -> tuple[float | None, bool, str | None]:
    """Retourne (score, limite_de_debit_atteinte, produit_ou_None)."""
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    try:
        r = session.get(NVD_URL, params={"cveId": cve}, headers=headers, timeout=20,
                        stream=True, allow_redirects=not headers)
    except requests.RequestException as exc:
        log.warning("NVD %s: %s", cve, exc)
        return None, False, None
    if headers and 300 <= r.status_code < 400:
        r.close()
        log.warning("NVD: redirection refusee pour %s (cle API non transmise)", cve)
        return None, False, None
    if r.status_code == 403:
        # Lire un debut de corps avant `close()` : apres fermeture, `r.text` vaut '' et le
        # motif NVD disparait (constat 1.8.25) ; le lire entier chargeait une reponse
        # hostile (constat 1.8.26).
        motif = _debut_borne(r)
        log.warning("NVD 403 for %s: missing/invalid API key or access denied (%s)",
                    cve, motif)
        return None, True, None
    if r.status_code == 429:
        r.close()
        log.warning("NVD: rate limit reached, stopping CVSS lookups for this run")
        return None, True, None
    if r.status_code != 200:
        r.close()
        return None, False, None
    try:
        vulns = json.loads(_lire_borne_ferme(r)).get("vulnerabilities", [])
    except (ValueError, AttributeError):
        return None, False, None
    if not vulns:
        return None, False, None  # CVE trop récente, pas encore analysée par le NVD
    cve_json = vulns[0].get("cve", {})
    return extract_cvss(cve_json), False, extract_product(cve_json)


def enrich(session: requests.Session, groups: dict[str, list[Article]],
           cvss_cache: dict[str, float],
           product_cache: dict[str, str] | None = None) -> dict[str, dict]:
    """Ajoute EPSS/CVSS/produit aux articles qui citent des CVE, puis recalcule score et pastille."""
    articles = [a for v in groups.values() for a in v if a.cves]
    if not articles:
        return {}
    all_cves = sorted({c for a in articles for c in a.cves})
    epss = fetch_epss(session, all_cves)
    produits = dict(product_cache or {})

    # CVSS : CVE des articles les plus dangereux d'abord, en respectant la limite de débit du NVD
    order: list[str] = []
    for a in sorted(articles, key=lambda x: x.score, reverse=True):
        for c in a.cves:
            if c not in order:
                order.append(c)
    cvss = {c: cvss_cache[c] for c in all_cves if c in cvss_cache}
    to_fetch = [c for c in order if c not in cvss][:MAX_CVSS]
    pause = 0.7 if NVD_API_KEY else 6.5
    for i, c in enumerate(to_fetch):
        if _budget_epuise():
            log.warning("CVSS: budget epuise, %d CVE non interrogees", len(to_fetch) - i)
            break
        if i:
            time.sleep(pause)
        score, rate_limited, produit = fetch_cvss(session, c)
        if score is not None:
            cvss[c] = score
        if produit:
            produits[c] = produit
        if rate_limited:
            break
    log.info("CVSS: %d/%d CVE filled (cache included)", len(cvss), len(all_cves))

    for a in articles:
        e_values = [epss[c] for c in a.cves if c in epss]
        c_values = [cvss[c] for c in a.cves if c in cvss]
        a.epss = max(e_values) if e_values else None
        a.cvss = max(c_values) if c_values else None
        produit_nvd = next((produits[c] for c in a.cves if c in produits), None)
        # Le NVD prime (nommage homogene), mais son silence ne doit pas effacer le produit
        # lu dans l'enregistrement CVE : c'est le seul dont dispose une fiche fraiche.
        if produit_nvd:
            a.product = produit_nvd
        a.score += enrichment_bonus(a.epss, a.cvss)
        if a.source == SOURCE_KEV and KEV_ALWAYS_CRITICAL:
            a.score = max(a.score, CRITICAL_THRESHOLD)
        a.severity = severity_badge(a.score)
    for items in groups.values():
        items.sort(key=lambda a: (a.score, a.volume, a.date), reverse=True)
    return {c: {"epss": epss.get(c), "cvss": cvss.get(c), "produit": produits.get(c)}
            for c in all_cves}


# --- Rendu -------------------------------------------------------------------
def compute_totals(groups: dict[str, list[Article]], *,
                   total_sources: int | None = None) -> dict:
    articles = [a for v in groups.values() for a in v]
    cves = {c for a in articles for c in a.cves}
    ttp_top = Counter(c for a in articles for c in a.ttps).most_common(5)
    actor_top = Counter(c for a in articles for c in a.actors).most_common(5)
    by_country = Counter(c for a in articles for c in a.countries)
    return {
        "total": len(articles),
        "critical": sum(1 for a in articles if a.severity == "🔴"),
        "important": sum(1 for a in articles if a.severity == "🟠"),
        "cves": len(cves),
        "cves_ransomware": len({c for a in articles if "🔥" in a.tags for c in a.cves}),
        "attacks": sum(1 for a in articles if a.source == SOURCE_RANSOMWARE_LIVE),
        "campaigns": sum(1 for a in articles if "⚡" in a.tags),
        # Orca est un jeu de donnees externe, pas un des flux/API du bandeau.
        "active_sources": len([s for s in groups if s != SOURCE_ORCA]),
        "total_sources": (_sources_tentees_prevues()
                          if total_sources is None else total_sources),
        "by_country": by_country,
        "countries": len(by_country),
        "ttp_top": ttp_top,
        "actor_top": actor_top,
    }


def top_priorities(groups: dict[str, list[Article]], n: int = TOP_N,
                   max_kev: int = TOP_MAX_KEV) -> list[Article]:
    """Importants/critiques uniquement, triés par score ; les entrées KEV sont plafonnées."""
    every = [a for v in groups.values() for a in v if a.score >= IMPORTANT_THRESHOLD]
    every.sort(key=lambda a: (a.score, a.volume, a.date), reverse=True)
    chosen: list[Article] = []
    kev_count = 0
    for a in every:
        if a.source == SOURCE_KEV:
            if kev_count >= max_kev:
                continue
            kev_count += 1
        chosen.append(a)
        if len(chosen) >= n:
            break
    return chosen


def limit_for_email(groups: dict[str, list[Article]],
                    max_total: int | None = None) -> dict[str, list[Article]]:
    """Réduit le nombre d'articles affichés pour rester sous la limite de Gmail.

    Distribution circulaire (rang 0 de chaque source, puis rang 1...) : on garde
    les meilleurs scores de chaque source plutôt que de vider les dernières catégories.
    """
    if max_total is None:
        max_total = MAX_EMAIL_ARTICLES
    total = sum(len(v) for v in groups.values())
    if total <= max_total:
        # On filtre aussi ici : un groupe vide ferait planter le rendu (articles[0]).
        return {source: articles for source, articles in groups.items() if articles}
    result: dict[str, list[Article]] = {source: [] for source in groups}
    position = 0
    remaining = max_total
    while remaining > 0:
        added = False
        for source, articles in groups.items():
            if position < len(articles) and remaining > 0:
                result[source].append(articles[position])
                remaining -= 1
                added = True
        if not added:
            break
        position += 1
    log.info("E-mail: %d/%d items displayed (cap %d)", max_total - remaining, total, max_total)
    return {source: articles for source, articles in result.items() if articles}


def country_sections(groups: dict[str, list[Article]],
                     per_country: int = MAX_ARTICLES_PER_COUNTRY,
                     max_total: int = MAX_COUNTRY_ARTICLES) -> list[tuple[str, list[Article]]]:
    """Articles rattachés à chaque pays de l'empreinte IBM, le plus fourni d'abord.

    Un article peut apparaître dans plusieurs pays : la liste par pays ne garde que le titre,
    le détail complet restant dans les rubriques par source.
    """
    ranked = sorted((a for v in groups.values() for a in v),
                    key=lambda a: (a.score, a.date), reverse=True)
    buckets: dict[str, list[Article]] = {}
    budget = max_total
    for a in ranked:
        if budget <= 0:
            break
        for code in a.countries:
            if code not in COUNTRIES:
                continue
            bucket = buckets.setdefault(code, [])
            if len(bucket) < per_country:
                bucket.append(a)
                budget -= 1
    return sorted(buckets.items(), key=lambda kv: (-len(kv[1]), COUNTRIES[kv[0]]["name"]))


def _stack_watch_item(a: Article) -> bool:
    """La rubrique stack ne garde que les articles porteurs d'un signal sécurité.

    Sans ce filtre, « Microsoft 365 » ramènerait toutes les annonces produit ; un article y entre
    donc seulement s'il cite une CVE, une technique/campagne/ransomware, ou si son titre parle
    vraiment de sécurité.
    """
    return bool(a.cves) or any(m in a.tags for m in ("💥", "⚡", "🔥")) or is_relevant(a.title)


def stack_sections(groups: dict[str, list[Article]],
                   per_product: int = MAX_STACK_PER_PRODUCT,
                   max_total: int = MAX_STACK_ARTICLES) -> list[tuple[str, list[Article]]]:
    """Articles rattachés à chaque produit de ta stack, dans l'ordre Box, Slack, Teams, Outlook."""
    ranked = sorted((a for v in groups.values() for a in v),
                    key=lambda a: (a.score, a.date), reverse=True)
    buckets: dict[str, list[Article]] = {}
    budget = max_total
    for a in ranked:
        if budget <= 0:
            break
        if not _stack_watch_item(a):
            continue
        for name in a.stack:
            bucket = buckets.setdefault(name, [])
            if len(bucket) < per_product:
                bucket.append(a)
                budget -= 1
    order = list(STACK_PRODUCTS)
    return sorted(buckets.items(), key=lambda kv: order.index(kv[0]) if kv[0] in order else 99)


def _format_epss(epss: float | None) -> str:
    if epss is None:
        return "EPSS n/a"
    return "EPSS <1 %" if epss < 0.01 else f"EPSS {epss * 100:.0f} %"


def _reminder_line(r: dict) -> str:
    parts = [f"seen for {r['days']} d", _format_epss(r["epss"]), "still in KEV"]
    if r["ransomware"]:
        parts.append("🔥 ransomware")
    return " · ".join(parts)


def _vendor_line(f: dict) -> str:
    return f"{f['vendor']} ({f['count']}) {f['arrow']}"


def _badges(a: Article) -> str:
    return " ".join(x for x in (a.severity, a.tags) if x)


def _cvss_versions_texte(versions: dict) -> str:
    """« 6.9 (v4.0) / 7.3 (v3.1/v3.0) / 7.5 (v2.0) » : un score par version, doublons groupes.

    Les fiches VulDB declarent v3.1 et v3.0 avec le meme score : l'ecrire deux fois allonge la
    ligne sans rien dire, alors que la difference v4/v3.1, elle, peut faire franchir un seuil.
    """
    groupes: list[tuple[float, list[str]]] = []
    for nom in _VERSIONS_ORDRE:
        if nom not in versions:
            continue
        score = float(versions[nom])
        if groupes and abs(groupes[-1][0] - score) < 0.05:
            groupes[-1][1].append(nom)
        else:
            groupes.append((score, [nom]))
    return " / ".join(f"{score:.1f} ({'/'.join(noms)})" for score, noms in groupes)


def _metrics(a: Article) -> str:
    parts = []
    # Le produit visé d'abord : « apache ofbiz » vaut mieux qu'un simple numéro de CVE.
    if a.product:
        parts.append(a.product)
    if a.epss is not None:
        parts.append("EPSS <1 %" if a.epss < 0.01 else f"EPSS {a.epss * 100:.0f} %")
    # Une fiche peut valoir 6,9 en v4 et 7,3 en v3.1 : n'afficher que la version la plus
    # recente cacherait le franchissement d'un seuil. Les deux (ou plus) sont montrees.
    versions = getattr(a, "cvss_versions", None) or {}
    if len(versions) >= 2:
        parts.append("CVSS " + _cvss_versions_texte(versions))
    elif a.cvss is not None:
        parts.append(f"CVSS {a.cvss:.1f}")
    if getattr(a, "ampleur", 0) >= AMPLEUR_MINIMUM:
        parts.append(f"{_ampleur_lisible(a.ampleur)} exposés")
    # Verifie sur les donnees, pas sur une annonce : le compte du registre fait foi.
    fuite = getattr(a, "fuite_verifiee", None) or {}
    if fuite.get("comptes"):
        parts.append(f"\u2714 HIBP {_ampleur_lisible(int(fuite['comptes']))} comptes")
    # Recoupement : plusieurs redactions independantes, un seul evenement. Le lecteur voit
    # tout de suite si l'histoire tient sur une source ou sur cinq.
    if getattr(a, "voix_independantes", 0) >= 2:
        parts.append(f"{a.voix_independantes} rédactions")
    # Couverture inhabituelle : plusieurs rédactions en parlent, ce qui explique un score haut
    # même sur une faille ancienne.
    if a.corroborated >= CORROBORATION_MIN:
        parts.append(f"{a.corroborated} sources")
    return " · ".join(parts)


def _qualifiers(a: Article) -> str:
    parts = []
    if a.ttps:
        parts.append("TTP " + ", ".join(a.ttps))
    if a.actors:
        parts.append("Actor " + ", ".join(a.actors))
    if a.atlas:
        atlas = " · ".join(f"{tid} {ATLAS_TECHNIQUES.get(tid, '')}".strip() for tid in a.atlas)
        parts.append("ATLAS " + atlas)
    return " · ".join(parts)


def _country_links_html(info: dict) -> str:
    return " · ".join(
        f'<a href="{html.escape(url, quote=True)}" target="_blank" rel="noopener noreferrer">'
        f"{html.escape(label)}</a>"
        for label, url in info["links"]
    )


def _country_links_text(info: dict) -> str:
    return " · ".join(f"{label} ({url})" for label, url in info["links"])


def _cve_links_html(cve: str) -> str:
    c = html.escape(cve, quote=True)
    num = html.escape(cve.replace("CVE-", ""), quote=True)
    return (
        f'<a href="https://nvd.nist.gov/vuln/detail/{c}" target="_blank" rel="noopener noreferrer">NVD</a> · '
        f'<a href="https://www.exploit-db.com/search?cve={num}" target="_blank" rel="noopener noreferrer">Exploit-DB</a> · '
        f'<a href="https://github.com/advisories?query={c}" target="_blank" rel="noopener noreferrer">GitHub</a>'
    )


def _cve_links_text(cve: str) -> str:
    num = cve.replace("CVE-", "")
    return (
        f"NVD: https://nvd.nist.gov/vuln/detail/{cve} · "
        f"Exploit-DB: https://www.exploit-db.com/search?cve={num} · "
        f"GitHub: https://github.com/advisories?query={cve}"
    )


def silent_sources(conn: sqlite3.Connection | None, today: datetime,
                   days: int | None = None, exclure: set[str] | None = None
                   ) -> list[tuple[str, int, int]]:
    """Sources en retard sur leur cadence : (nom, age, cadence attendue).

    Un flux peut repondre parfaitement et ne plus rien contenir : un PSIRT qui change d'URL, un
    blog qui s'arrete. Le bandeau d'erreurs ne les voit pas, puisque techniquement tout va bien.

    Le seuil n'est plus unique : chaque source a la cadence de sa categorie (`cadence_source`).
    Un mensuel signale a quinze jours apprenait a ignorer le bandeau. `days` force le meme seuil
    pour toutes les sources (mesure, tests).

    Seules les sources ayant au moins un article en base sont examinees : une source ajoutee
    recemment serait signalee a tort. `exclure` ecarte celles qui ont justement publie ou
    echoue pendant ce run — la base n'est ecrite qu'apres le rendu, donc sans cela une source
    qui vient de livrer cinq articles serait annoncee muette.
    """
    if conn is None:
        return []
    # La date du dernier article *publie* par le flux quand elle est connue ; la table des
    # articles sert de repli, pour les sources jamais revues depuis la migration.
    rows: list[tuple[str, str]] = []
    try:
        rows = list(conn.execute(
            "SELECT nom, dernier_article FROM sources WHERE dernier_article IS NOT NULL"))
    except sqlite3.Error:
        rows = []
    try:
        connues_en_base = {str(nom) for nom, _ in rows}
        for source, dernier in conn.execute(
                "SELECT source, MAX(vu_le) FROM articles GROUP BY source"):
            if str(source) not in connues_en_base:
                rows.append((str(source), str(dernier)))
    except sqlite3.Error:
        if not rows:
            return []
    # Une source retirée du code garde ses articles en base : sans ce filtre, elle resterait
    # signalée « muette » des mois après sa suppression.
    sources_actives = [s for s in RSS_SOURCES if not s.get("disabled")]
    connues = {s["name"] for s in sources_actives}
    # La cadence vient de la categorie ; `days` la force pour toutes (mesure, tests).
    seuils = {s["name"]: (days if days is not None else cadence_source(s))
              for s in sources_actives}
    exclues = exclure or set()
    muettes = []
    for source, dernier in rows:
        if not source or source not in connues or source in exclues:
            continue
        # Ce que le flux vient de publier prime sur ce que la base contenait : au premier run
        # apres un changement de mesure, la base parle encore de l'ancienne methode.
        dernier = SOURCE_FRAICHEUR.get(str(source)) or dernier
        if not dernier:
            continue
        try:
            age = (today.date() - datetime.fromisoformat(str(dernier)[:10]).date()).days
        except (TypeError, ValueError):
            continue
        seuil = seuils.get(str(source), days if days is not None else CADENCE_PAR_DEFAUT)
        if age >= seuil:
            muettes.append((str(source), age, seuil))
    return sorted(muettes, key=lambda kv: -kv[1])


def inject_section_articles(groups: dict[str, list[Article]],
                            displayed: dict[str, list[Article]],
                            per_country: int = 4, per_product: int = 4,
                            budget: int = 24) -> dict[str, list[Article]]:
    """Compromis entre rubriques riches et liens valides.

    Les sections pays et stack renvoient vers l'entree complete, situee dans la liste ci-dessous.
    Pour qu'un article cite ne mene jamais dans le vide, on le fait remonter dans la liste
    affichee — mais avec un budget borne, sinon on contournerait le plafond general.

    Seules les sources deja presentes dans la liste sont enrichies : ajouter une source inedite
    casserait l'ordre des rubriques.
    """
    affiches = {a.link for items in displayed.values() for a in items}
    ranked = sorted((a for v in groups.values() for a in v),
                    key=lambda a: (a.score, a.date), reverse=True)

    candidats: list[Article] = []
    par_pays: dict[str, int] = {}
    par_produit: dict[str, int] = {}
    for a in ranked:
        utile = False
        for code in a.countries:
            if code in COUNTRIES and par_pays.get(code, 0) < per_country:
                par_pays[code] = par_pays.get(code, 0) + 1
                utile = True
        for produit in a.stack:
            if par_produit.get(produit, 0) < per_product:
                par_produit[produit] = par_produit.get(produit, 0) + 1
                utile = True
        if utile and a.link not in affiches and a.source in displayed:
            candidats.append(a)
            affiches.add(a.link)

    for a in candidats[:budget]:
        displayed[a.source].append(a)
    return displayed


def liens_affiches(groups: dict[str, list[Article]], email_limit: int) -> set[str]:
    """Les liens réellement présents dans le rapport envoyé.

    La liste plafonnée ne suffit pas : les rubriques pays et produits réinjectent jusqu'à 24
    articles (`inject_section_articles`), et la section « priorités du jour » en affiche
    d'autres. Les compter comme affichés évite qu'ils reviennent le lendemain comme « cachés »
    par le plafond (B-21).
    """
    affiches = {source: list(items)
                for source, items in limit_for_email(groups, email_limit).items()}
    inject_section_articles(groups, affiches)
    # A15-M4 : les rendus calculent `top_priorities(displayed)` sur les articles retenus,
    # pas sur `groups` entier. Un article coupe par le plafond mais retenu ici etait marque
    # vu sans avoir ete envoye : il ne revenait plus.
    return {a.link for items in affiches.values() for a in items}


def _etiquette_langue(titre: str) -> str:
    """« [fr] » après un titre étranger : le lecteur sait pourquoi il ne le comprend pas."""
    langue = detecter_langue(titre)
    # Ni l'anglais ni le francais ne sont etiquetes : le programme est ecrit dans ces deux
    # langues, et un « [fr] » sur une source francaise serait du bruit pour son lecteur.
    if not langue or langue in ("en", "fr"):
        return ""
    return f' <small style="color:#888">[{langue}]</small>'


def _lien_html(url: str, texte: str) -> str:
    """Un lien seulement s'il mène quelque part de sûr.

    Un flux peut annoncer `javascript:` ou `data:` : le rendu de l'alerte filtrait déjà les
    schémas, le rapport quotidien non. Le rapport s'ouvre dans un navigateur (bouton « Ouvrir
    le dernier rapport ») : un lien de ce genre y exécutait du script dans l'origine du fichier.
    """
    url = str(url or "")
    if url.startswith(("http://", "https://")):
        return (f'<a href="{html.escape(url, quote=True)}" target="_blank" '
                f'rel="noopener noreferrer">{html.escape(str(texte))}</a>')
    return html.escape(str(texte))


# --- Partage sur X, Bluesky, Telegram et Discord ------------------------------
#
# Le message de partage est calculé ICI, une seule fois (décision « source unique »
# du 19 décembre 2026) : le pied du mail HTML, la version texte, le PDF (dérivé du
# texte) et le dépôt SecDailyBrief-social (partage.json) consomment le même texte.
# Les règles de sélection et de rédaction sont celles validées le 19 décembre :
# « TOP PRIORITIES » du rapport, regroupement par produit, score documenté,
# trois produits au plus, textes anglais sous les limites de chaque réseau.

PARTAGE_VERSION = 1
PARTAGE_LIMITE_X = 280
PARTAGE_LIMITE_BLUESKY = 300
PARTAGE_POIDS_URL_X = 23
PARTAGE_URL_PAGE = "https://itsanewborn-git.github.io/SecDailyBrief/social/{jour}.html"
PARTAGE_URL_DISCORD = "https://discord.com/app"
PARTAGE_LOGO_BASE = "https://itsanewborn-git.github.io/SecDailyBrief/social/logos/"
PARTAGE_URL_CODE = "github.com/itsanewborn-GIT/SecDailyBrief"
PARTAGE_FICHIER = "partage.json"
PARTAGE_ALERTE_VERSION = 1
BLUESKY_PDS = "https://bsky.social"
BLUESKY_COLLECTION = "app.bsky.feed.post"
_BLUESKY_TID_ALPHABET = "234567abcdefghijklmnopqrstuvwxyz"

_PARTAGE_ABREVIATIONS = (
    (r"\bemail security gateway\b", "ESG"),
    (r"\bsecure email gateway\b", "SEG"),
    (r"\bsecure web gateway\b", "SWG"),
    (r"\bvirtual private network\b", "VPN"),
    (r"\bremote code execution\b", "RCE"),
    (r"\bunified threat management\b", "UTM"),
    (r"\bweb application firewall\b", "WAF"),
    (r"\bendpoint detection and response\b", "EDR"),
    (r"\bsecurity information and event management\b", "SIEM"),
    (r"\bidentity and access management\b", "IAM"),
    (r"\bdata loss prevention\b", "DLP"),
    (r"\bsoftware as a service\b", "SaaS"),
)
_PARTAGE_GENERIQUES = frozenset({
    "exploit", "exploits", "exploited", "rce", "vulnerability", "vulnerabilities",
    "critical", "cve", "remote", "code", "execution", "flaw", "flaws", "attack",
    "attacks", "attackers", "zero-day", "zeroday", "new", "the", "and", "for",
    "with", "under", "from", "via", "update", "security", "advisory",
})
_PARTAGE_RE_CVE_TITRE = re.compile(r"^CVE-\d{4}-\d{4,}:\s*(.+)$")
_PARTAGE_RE_VERSION = re.compile(r"\b\d+(?:\.\d+)*\b")
_PARTAGE_RE_ESPACES = re.compile(r"\s+")
_PARTAGE_RE_AND = re.compile(r"\s+and\s+", re.IGNORECASE)
_PARTAGE_MOTS_A_RETIRER = frozenset({"firmware", "software", "firmwares"})
_PARTAGE_URL = re.compile(
    r"(?:https?://[^\s<>\"']+"
    r"|(?<![\w@./-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?:/[^\s<>\"']*)?)",
    re.IGNORECASE,
)
_PARTAGE_RE_RCE = re.compile(r"(?<![\w])rce(?![\w])|remote code execution", re.IGNORECASE)
_PARTAGE_DETAILS = (
    (re.compile(r"eras(?:e|es|ed|ing)\s+(?:the\s+)?logs|delete[sd]?\s+(?:the\s+)?logs", re.I),
     "logs erasable"),
    (re.compile(r"authentication\s+bypass", re.I), "authentication bypass"),
    (re.compile(r"privilege\s+escalation", re.I), "privilege escalation"),
    (re.compile(r"path\s+traversal", re.I), "path traversal"),
    (re.compile(r"sql\s+injection", re.I), "SQL injection"),
    (re.compile(r"command\s+injection", re.I), "command injection"),
    (re.compile(r"deseriali[sz]ation", re.I), "deserialization"),
)
_PARTAGE_MOTS_INFRA = (
    "email security gateway", "email gateway", "secure email gateway", "gateway",
    "passerelle", "firewall", "pare-feu", "vpn", "virtual private network",
    "remote access", "acces distant", "remote desktop", "router", "routeur", "switch",
    "commutateur", "load balancer", "reverse proxy", "proxy", "edge device",
    "hypervisor", "hyperviseur", "backup", "sauvegarde", "active directory",
    "domain controller", "identity provider", "kubernetes", "container", "dns", "bgp",
    "scada", "ics", "citrix", "netscaler", "fortigate", "big-ip", "exchange server", "erp",
)
_PARTAGE_RE_INFRA = tuple(
    re.compile(r"(?<![\w])" + re.escape(m) + r"(?![\w])") for m in _PARTAGE_MOTS_INFRA
)


def _partage_sans_accents(texte: str) -> str:
    decompose = unicodedata.normalize("NFKD", texte)
    return "".join(ch for ch in decompose if not unicodedata.combining(ch))


def _partage_cle_famille(nom: str) -> frozenset[str]:
    texte = _partage_sans_accents(nom.lower())
    texte = _PARTAGE_RE_VERSION.sub(" ", texte)
    jetons = re.findall(r"[a-z][a-z0-9]+", texte)
    return frozenset(j for j in jetons if j not in {"and", "the", "des", "les", "pour"})


def _partage_meme_famille(a: str, b: str) -> bool:
    ta, tb = _partage_cle_famille(a), _partage_cle_famille(b)
    if not ta or not tb:
        return False
    commun = ta & tb
    if not commun:
        return False
    if commun == ta or commun == tb:
        return True
    return len(commun) / len(ta | tb) >= 0.5


def _partage_majuscules(nom: str) -> str:
    morceaux = []
    for mot in nom.split():
        if mot.isupper() and len(mot) > 1:
            morceaux.append(mot)
        elif mot[:1].isalpha():
            morceaux.append(mot[:1].upper() + mot[1:].lower())
        else:
            morceaux.append(mot)
    return " ".join(morceaux)


def _partage_depuis_produit(produit: str) -> str:
    texte = _partage_sans_accents(produit).lower()
    texte = _PARTAGE_RE_VERSION.sub(" ", texte)
    texte = _PARTAGE_RE_ESPACES.sub(" ", texte).strip()
    for motif, sigle in _PARTAGE_ABREVIATIONS:
        texte = re.sub(motif, sigle, texte, flags=re.IGNORECASE)
    mots = [m for m in texte.split() if m not in _PARTAGE_MOTS_A_RETIRER]
    return _partage_majuscules(" ".join(mots))


def _partage_depuis_titre(titre: str) -> str:
    for brut in re.findall(r"[A-Za-z][A-Za-z0-9.+-]*", titre):
        mot = brut.rstrip(".,;:!?")
        if len(mot) < 3 or mot in {"CVE", "RCE", "RCE."}:
            continue
        if mot.isupper():
            continue
        if mot.lower() in _PARTAGE_GENERIQUES:
            continue
        if mot[0].isupper() and any(c.islower() for c in mot):
            return mot
    court = titre.strip()
    return (court[:24].rstrip() + "…") if len(court) > 24 else (court or "produit inconnu")


def _partage_nom_court(titre: str, produit: str | None) -> str:
    titre = titre.strip()
    trouve = _PARTAGE_RE_CVE_TITRE.match(titre)
    if trouve:
        nom = trouve.group(1).strip()
        nom = _PARTAGE_RE_AND.sub("/", nom)
        return _PARTAGE_RE_ESPACES.sub(" ", nom)
    if produit:
        nom = _partage_depuis_produit(produit)
        if nom:
            return nom
    return _partage_depuis_titre(titre)


def _partage_est_infra(candidat: dict) -> bool:
    texte = " ".join(
        filter(None, (
            candidat.get("nom"), candidat.get("produit"), candidat.get("titre"),
            " ".join(candidat.get("cves") or ()),
        ))
    )
    texte = _partage_sans_accents(texte.lower())
    return any(motif.search(texte) for motif in _PARTAGE_RE_INFRA)


def _partage_score(candidat: dict) -> int:
    total = 0
    if candidat.get("exploitation_active"):
        total += 100
    if candidat.get("kev"):
        total += 10
    if candidat.get("ransomware"):
        total += 20
    if candidat.get("automatable"):
        total += 15
    cvss = candidat.get("cvss")
    if cvss is not None:
        if cvss >= 9:
            total += 24
        elif cvss >= 7:
            total += 12
    epss = candidat.get("epss")
    if epss is not None and epss >= 0.5:
        total += 8
    sources = candidat.get("sources")
    if sources is not None and sources >= 3:
        total += 3
    if _partage_est_infra(candidat):
        total += 18
    return total


def _partage_fusionner(groupe: list[dict]) -> dict:
    representant = max(
        groupe, key=lambda c: (c["cvss"] if c.get("cvss") is not None else -1.0, -c["rang"])
    )
    cvss = [c["cvss"] for c in groupe if c.get("cvss") is not None]
    epss = [c["epss"] for c in groupe if c.get("epss") is not None]
    sources = [c["sources"] for c in groupe if c.get("sources") is not None]
    cves = sorted({cve for c in groupe for cve in (c.get("cves") or ())})
    fusion = dict(representant)
    fusion.update(
        exploitation_active=any(c.get("exploitation_active") for c in groupe),
        automatable=any(c.get("automatable") for c in groupe),
        kev=any(c.get("kev") for c in groupe),
        ransomware=any(c.get("ransomware") for c in groupe),
        cvss=max(cvss) if cvss else None,
        epss=max(epss) if epss else None,
        sources=max(sources) if sources else None,
        cves=cves,
        rang=min(c["rang"] for c in groupe),
    )
    return fusion


def _partage_regrouper(candidats: list[dict]) -> list[dict]:
    groupes: list[list[dict]] = []
    for candidat in candidats:
        for groupe in groupes:
            if any(_partage_meme_famille(candidat["nom"], membre["nom"]) for membre in groupe):
                groupe.append(candidat)
                break
        else:
            groupes.append([candidat])
    return [_partage_fusionner(groupe) for groupe in groupes]


def _partage_retenir(candidats: list[dict], plafond: int = 3) -> list[dict]:
    uniques = _partage_regrouper(candidats)
    classes = sorted(uniques, key=lambda c: (-_partage_score(c), c["rang"]))
    return classes[: max(0, plafond)]


def _partage_poids_caractere(caractere: str) -> int:
    code = ord(caractere)
    if code <= 4351 or 8192 <= code <= 8205 or 8208 <= code <= 8223 or 8242 <= code <= 8247:
        return 1
    return 2


def _partage_poids_x(texte: str) -> int:
    total = 0
    position = 0
    for trouve in _PARTAGE_URL.finditer(texte):
        total += sum(_partage_poids_caractere(c) for c in texte[position : trouve.start()])
        total += PARTAGE_POIDS_URL_X
        position = trouve.end()
    total += sum(_partage_poids_caractere(c) for c in texte[position:])
    return total


def _partage_longueur_bluesky(texte: str) -> int:
    """Mesure locale conservatrice, sans implementer UAX #29.

    Les marques combinantes sont exclues apres NFC ; les sequences ZWJ, drapeaux et
    modificateurs de teint peuvent donc compter plusieurs unites pour un graphieme.
    Le serveur ne recoit jamais un texte plus long que ce que cette mesure accepte.
    """
    return sum(1 for c in unicodedata.normalize("NFC", texte) if not unicodedata.combining(c))


def _partage_qualifier(candidat: dict, avec_cvss: bool = True) -> str:
    morceaux: list[str] = []
    rce = bool(_PARTAGE_RE_RCE.search(
        f"{candidat.get('titre', '')} {candidat.get('nom', '')}"
    ))
    if candidat.get("automatable") and rce:
        morceaux.append("automatable RCE")
    elif candidat.get("exploitation_active"):
        morceaux.append("actively exploited")
    elif candidat.get("kev"):
        morceaux.append("known exploited (KEV)")
    if candidat.get("ransomware") and "ransomware" not in morceaux:
        morceaux.append("ransomware")
    for motif, libelle in _PARTAGE_DETAILS:
        if motif.search(candidat.get("titre") or "") and libelle not in morceaux:
            morceaux.append(libelle)
    if candidat.get("automatable") and not rce:
        morceaux.append("automatable")
    if not morceaux:
        morceaux.append("critical flaw")
    texte = ", ".join(morceaux)
    if avec_cvss and candidat.get("cvss") is not None:
        texte += f" (CVSS {candidat['cvss']:.1f})"
    return texte


def _partage_assembler(candidats, url_page: str, avec_cvss: bool) -> str:
    """Même gabarit que l'alerte : en-tête avec le hashtag, lignes, lien court."""
    lignes = [ENTETE_ALERTES]
    for candidat in candidats:
        lignes.append(
            f"- {candidat['nom']}: {_partage_qualifier(candidat, avec_cvss=avec_cvss)}"
        )
    lignes.append(f"Details: {url_page}")
    return "\n".join(lignes)


def _partage_composer(retenus: list[dict], url_page: str, reseau: str) -> dict:
    if reseau == "x":
        mesure, limite = _partage_poids_x, PARTAGE_LIMITE_X
    elif reseau == "bluesky":
        mesure, limite = _partage_longueur_bluesky, PARTAGE_LIMITE_BLUESKY
    else:  # pragma: no cover - les deux seuls réseaux du message
        raise ValueError(reseau)
    for nb in range(len(retenus), -1, -1):
        for avec_cvss in ((True, False) if nb else (False,)):
            texte = _partage_assembler(retenus[:nb], url_page, avec_cvss)
            poids = mesure(texte)
            if poids <= limite:
                if nb == len(retenus) and (
                    avec_cvss or all(c.get("cvss") is None for c in retenus)
                ):
                    variante = "complet"
                else:
                    variante = f"{nb}/{len(retenus)} éléments" + (
                        "" if avec_cvss else ", sans CVSS"
                    )
                return {
                    "texte": texte,
                    "poids": poids,
                    "limite": limite,
                    "nb_elements": nb,
                    "avec_cvss": avec_cvss,
                    "variante": variante,
                }
    raise AssertionError("même le texte sans élément dépasse la limite")  # pragma: no cover


def _partage_candidat(article: Article, rang: int, kev: set[str]) -> dict:
    """Un candidat de partage : les faits du rapport, sans rien inventer."""
    cves = tuple(article.cves)
    return {
        "titre": article.title,
        "nom": _partage_nom_court(article.title, article.product),
        "exploitation_active": "⚔️ SSVC:active" in article.tags
        or "SSVC:active" in article.tags,
        "automatable": "🤖 SSVC:automatable" in article.tags
        or "SSVC:automatable" in article.tags,
        "produit": article.product,
        "cvss": article.cvss,
        "epss": article.epss,
        "sources": article.corroborated if article.corroborated >= CORROBORATION_MIN else None,
        "kev": any(str(c).upper() in kev for c in cves),
        "ransomware": "🔥" in (article.tags or ""),
        "cves": [str(c) for c in cves],
        "lien": article.link,
        "ttps": [str(t) for t in (article.ttps or ())],
        "rang": rang,
    }


def construire_partage(groups: dict[str, list[Article]], *, max_articles: int | None = None,
                       jour: str | None = None, raccourcir=None) -> dict:
    """Résumé de partage du jour : sélection, faits et textes X / Bluesky.

    Calculé sur les articles réellement affichés (mêmes `displayed`, `inject_section_articles`
    et `top_priorities` que le rapport), pour que le message partagé soit celui du mail.
    """
    jour = jour or datetime.now(TZ).date().isoformat()
    compteurs = compute_totals(groups)
    displayed = inject_section_articles(groups, limit_for_email(groups, max_articles))
    top = top_priorities(displayed)
    kev = {str(v.get("cveID") or "").upper() for v in KEV_VULNS if isinstance(v, dict)}
    priorites = [_partage_candidat(a, rang, kev) for rang, a in enumerate(top)]
    retenus = _partage_retenir(priorites)
    url = PARTAGE_URL_PAGE.format(jour=jour)
    actif = RACCOURCIR_ALERTES if raccourcir is None else raccourcir
    if callable(actif):
        url = _raccourcir_si_possible(url, actif)
    return {
        "version": PARTAGE_VERSION,
        "date": jour,
        "url": url,
        "compteurs": {
            "total": compteurs["total"],
            "critiques": compteurs["critical"],
            "importants": compteurs["important"],
            "cves": compteurs["cves"],
        },
        "priorites": priorites,
        "retenus": retenus,
        "textes": {reseau: _partage_composer(retenus, url, reseau)
                   for reseau in ("x", "bluesky")},
    }


def liens_partage(partage: dict) -> dict[str, str]:
    """URLs de partage (X, Bluesky, Telegram, Discord) pour le message du jour."""
    textes = partage.get("textes") or {}
    texte_x = (textes.get("x") or {}).get("texte", "")
    texte_b = (textes.get("bluesky") or {}).get("texte", "")
    # Le rapport quotidien pointe sa page du jour. Une alerte porte l'URL de l'article
    # (ou, à défaut, la page du jour) dans son propre payload, sans toucher partage.json.
    url_alerte = partage.get("url")
    url_page = (url_alerte if _url_partage_http_sure(url_alerte)
                else PARTAGE_URL_PAGE.format(jour=partage.get("date", "")))
    # Telegram exige un `url` ; le texte qu'il préremplit est celui de X, moins la ligne
    # « Details: … » que le paramètre `url` fournit déjà.
    texte_t = "\n".join(
        ligne for ligne in texte_x.splitlines() if not ligne.startswith("Details: ")
    )
    return {
        "x": "https://x.com/intent/tweet?text=" + quote(texte_x, safe=""),
        "bluesky": "https://bsky.app/intent/compose?text=" + quote(texte_b, safe=""),
        "telegram": "https://t.me/share/url?url=" + quote(url_page, safe="")
        + "&text=" + quote(texte_t, safe=""),
        # Discord n'expose pas de web intent prérempli : le logo ouvre son client web.
        "discord": PARTAGE_URL_DISCORD,
    }


def _partage_bloc_html(partage: dict) -> str:
    """Pied de mail : logos X, Bluesky, Telegram puis Discord en texte (sans son logo)."""
    liens = liens_partage(partage)
    morceaux = []
    for cle, nom in (
        ("x", "X"), ("bluesky", "Bluesky"), ("telegram", "Telegram")
    ):
        morceaux.append(
            f'<a href="{html.escape(liens[cle], quote=True)}" target="_blank" '
            f'rel="noopener noreferrer" title="Partager sur {nom}" '
            'style="text-decoration:none">'
            f'<img src="{PARTAGE_LOGO_BASE}{cle}.png" width="20" height="20" '
            f'alt="{nom}" style="border:0;vertical-align:middle;margin:0 2px"></a>'
        )
    morceaux.append(
        f'<a href="{html.escape(liens["discord"], quote=True)}" target="_blank" '
        'rel="noopener noreferrer" title="Partager sur Discord" '
        'style="text-decoration:none;color:#555;font-weight:600;margin:0 2px">'
        "Discord</a>"
    )
    return (
        '<p style="margin:18px 0 0;text-align:center;font-size:12px;color:#555">'
        'Partager sur ' + "".join(morceaux) + "</p>"
    )


def _url_partage_http_sure(url: object) -> bool:
    """URL http(s) sans blanc ni caractère de contrôle, avec un hôte exploitable."""
    if not isinstance(url, str) or not url:
        return False
    if any(caractere.isspace() or ord(caractere) < 32 or ord(caractere) == 127
           for caractere in url):
        return False
    try:
        morceaux = urlsplit(url)
        return (morceaux.scheme.lower() in ("http", "https")
                and bool(morceaux.netloc) and bool(morceaux.hostname))
    except ValueError:
        return False


def _partage_bloc_texte(partage: dict) -> str:
    """Version texte : les mêmes liens, en clair (le PDF les transforme en liens cliquables)."""
    liens = liens_partage(partage)
    return (
        "\n\nPartager sur\n"
        f"X : {liens['x']}\n"
        f"Bluesky : {liens['bluesky']}\n"
        f"Telegram : {liens['telegram']}\n"
        f"Discord : {liens['discord']}"
    )


def _composer_texte_partage_alerte(articles: list[Article], url: str, reseau: str, *,
                                   orca: bool) -> dict:
    """Texte d'intention d'une alerte, borné comme le partage quotidien."""
    if reseau == "x":
        mesure, limite = _partage_poids_x, PARTAGE_LIMITE_X
    elif reseau == "bluesky":
        mesure, limite = _partage_longueur_bluesky, PARTAGE_LIMITE_BLUESKY
    else:  # pragma: no cover - les deux seuls réseaux du message
        raise ValueError(reseau)
    if not orca:
        resumes = [resume_alerte_courte(article) for article in articles]
        for nb in range(min(3, len(articles)), -1, -1):
            surplus = len(articles) - nb
            for avec_surplus in ((True, False) if surplus else (False,)):
                lignes = [ENTETE_ALERTES]
                lignes.extend(f"- {resume}" for resume in resumes[:nb])
                if avec_surplus:
                    lignes.append(f"+{surplus} more on the page")
                lignes.append(f"Details: {url}")
                texte = "\n".join(lignes)
                poids = mesure(texte)
                if poids <= limite:
                    return {
                        "texte": texte, "poids": poids, "limite": limite,
                        "nb_elements": nb,
                        "variante": "complet" if nb == min(3, len(articles))
                        and not (surplus and not avec_surplus) else "alertes reduites",
                    }
        raise AssertionError("même le message sans alerte dépasse la limite")  # pragma: no cover
    prefixe = "AI security alert: "
    titre = " ".join(str(articles[0].title).split())
    reste = f" (+{len(articles) - 1})" if len(articles) > 1 else ""
    for taille in range(min(len(titre), 180), -1, -1):
        fragment = titre[:taille].rstrip()
        if fragment and taille < len(titre):
            fragment += "…"
        # Un seul lien dans le message : X choisit sinon la carte du dépôt GitHub
        # (« Code: … », dernière URL) au lieu de la page auto-hébergée des alertes.
        texte = (f"{prefixe}{fragment or 'urgent item(s)'}{reste}\n"
                 f"Details: {url}")
        poids = mesure(texte)
        if poids <= limite:
            return {
                "texte": texte, "poids": poids, "limite": limite,
                "nb_elements": 1 if fragment else 0,
                "variante": "complet" if taille == len(titre) else "titre tronque",
            }
    raise AssertionError("même le titre minimal dépasse la limite")  # pragma: no cover


_RE_ID_ALERTE = re.compile(r"\b(?:WID-SEC-[A-Za-z0-9-]+|GHSA-[a-z0-9-]+)\b", re.IGNORECASE)


def _identifiant_alerte(a: Article, *, kind: str = "cyber") -> str:
    """Clé stable et courte d'une alerte : CVE d'abord, sinon identifiant de l'avis."""
    cves = [str(c) for c in a.cves]
    if kind == "ai":
        infos = a.orca if isinstance(a.orca, dict) else {}
        return "ai:" + str(infos.get("id") or a.link)
    if cves:
        return "cve:" + cves[0]
    trouve = _RE_ID_ALERTE.search(f"{a.title} {a.link}")
    if trouve:
        return "lien:" + trouve.group(0).upper()
    return "lien:" + str(a.link)


def ancre_alerte(identifiant: str) -> str:
    """Fragment HTML stable vers une carte d'alerte (mêmes règles dans le dépôt social)."""
    texte = str(identifiant)
    if texte.startswith("cve:"):
        texte = "CVE-" + texte[4:] if not texte[4:].upper().startswith("CVE-") else texte[4:]
    elif texte.startswith("ai:"):
        texte = "ai-" + texte[3:]
    elif texte.startswith("lien:"):
        reste = texte[5:]
        if not _RE_ID_ALERTE.fullmatch(reste):
            texte = "lien-" + hashlib.sha1(reste.encode("utf-8")).hexdigest()[:10]
        else:
            texte = reste
    return "alerte-" + re.sub(r"[^A-Za-z0-9_-]+", "-", texte).strip("-")


_LIENS_COURTS: dict[str, str] = {}
_RE_LIEN_ISGD = re.compile(r"^https://is\.gd/[A-Za-z0-9_-]{4,32}$")
_RE_LIEN_TINYURL = re.compile(r"^https://tinyurl\.com/[A-Za-z0-9_-]{4,64}$")
_DELAI_LIEN_COURT = 5.0
RACCOURCIR_ALERTES = None


def _raccourcir_avec(session: requests.Session, nom: str, service: str, url: str,
                     params: dict[str, str], motif) -> str | None:
    """Un essai borné chez un fournisseur ; un échec est dit et rend None."""
    reponse = None
    debut = time.monotonic()
    try:
        reponse = _get_publique(
            session,
            service,
            https_seulement=True,
            params=params,
            timeout=_DELAI_LIEN_COURT,
            stream=True,
        )
        code = getattr(reponse, "status_code", 0)
        if code != 200:
            log.warning("Lien court %s: HTTP %s, repli sur le service suivant", nom, code)
            return None
        if time.monotonic() - debut > _DELAI_LIEN_COURT:
            log.warning("Lien court %s trop lent, repli sur le service suivant", nom)
            return None
        reste = max(0.1, _DELAI_LIEN_COURT - (time.monotonic() - debut))
        donnees = _lire_borne_ferme(reponse, 160, delai=reste)
        reponse = None
        if time.monotonic() - debut > _DELAI_LIEN_COURT:
            log.warning("Lien court %s trop lent, repli sur le service suivant", nom)
            return None
        court = donnees.decode("ascii", "replace").strip()
    except (requests.RequestException, AdresseRefusee, ValueError, OSError) as exc:
        log.warning("Lien court %s indisponible (%s), repli sur le service suivant",
                    nom, type(exc).__name__)
        return None
    finally:
        if reponse is not None:
            with contextlib.suppress(OSError):
                reponse.close()
    if not motif.fullmatch(court):
        log.warning("Lien court %s inattendu, repli sur le service suivant", nom)
        return None
    return court


def raccourcir_lien(url: str) -> str:
    """Raccourcit via is.gd puis TinyURL ; l'URL d'origine reste le repli sans échec."""
    if url in _LIENS_COURTS:
        return _LIENS_COURTS[url]
    session = requests.Session()
    try:
        for nom, service, params, motif in (
            ("is.gd", "https://is.gd/create.php",
             {"format": "simple", "url": url}, _RE_LIEN_ISGD),
            ("TinyURL", "https://tinyurl.com/api-create.php", {"url": url}, _RE_LIEN_TINYURL),
        ):
            court = _raccourcir_avec(session, nom, service, url, params, motif)
            if court is not None:
                if len(court) >= len(url):
                    log.warning("Lien court %s pas plus court, repli sur le service suivant", nom)
                    continue
                _LIENS_COURTS[url] = court
                return court
    finally:
        session.close()
    # Repli négatif pour ce passage : HTML, texte et partage.json gardent le même choix.
    _LIENS_COURTS[url] = url
    log.warning("Aucun lien court obtenu pour le partage, URL complète conservée")
    return url


def _raccourcir_si_possible(url: str, raccourcir) -> str:
    """Applique un raccourcisseur fourni (tests ou production) avec repli sur ``url``."""
    if not callable(raccourcir):
        return url
    try:
        court = raccourcir(url)
    except Exception as exc:  # noqa: BLE001 - un raccourcisseur ne fait jamais perdre l'alerte
        log.warning("Raccourcissement du lien impossible (%s), URL complète conservée", type(exc).__name__)
        return url
    if isinstance(court, str) and _url_partage_http_sure(court) and len(court) < len(url):
        return court
    return url


RACCOURCIR_ALERTES = raccourcir_lien


def construire_partage_alerte(articles: list[Article], *, orca: bool = False,
                              jour: str | None = None, raccourcir=None) -> dict:
    """Payload de partage propre à une alerte, sans écrire ``partage.json``.

    Le lien « Details » pointe la page autonome du jour, auto-hébergée sur GitHub Pages :
    elle porte les alertes immédiates en tête puis le rapport complet. Un seul lien dans
    le texte, pour que X n'affiche pas la carte du dépôt GitHub à la place.
    """
    if not articles:
        raise ValueError("une alerte sans article n'a rien à partager")
    jour = jour or datetime.now(TZ).date().isoformat()
    kind = "ai" if orca else "cyber"
    url = PARTAGE_URL_PAGE.format(jour=jour) + "#" + ancre_alerte(
        _identifiant_alerte(articles[0], kind=kind))
    if callable(raccourcir):
        url = _raccourcir_si_possible(url, raccourcir)
    return {
        "version": PARTAGE_ALERTE_VERSION,
        "date": jour,
        "url": url,
        "textes": {reseau: _composer_texte_partage_alerte(articles, url, reseau, orca=orca)
                   for reseau in ("x", "bluesky")},
    }



#: Un seul niveau de détail dans le HTML : un résumé court pour chaque entrée qui en a un,
#: qu'elle soit critique ou importante. Au-delà, le texte intégral reste derrière le lien source.
RESUME_PUBLIC_MAX = 240
VULNCHECK_SANS_DESCRIPTION = "no vulnerability description was supplied by the source"


def _tronquer_resume(texte: str, plafond: int = RESUME_PUBLIC_MAX) -> str:
    """Ramène un texte sur une ligne, sous le plafond, sans couper un mot en deux."""
    texte = _normaliser_titre(texte)
    if len(texte) <= plafond:
        return texte
    coupe = texte[:plafond - 1].rstrip()
    # Préférer la dernière phrase complète si elle remplit déjà les quatre cinquièmes du budget ;
    # sinon on continue dans la phrase suivante pour ne pas s'arrêter sur un simple contexte.
    fins = [m.end() for m in re.finditer(r"[.!?](?=\s|$)", coupe)]
    if fins and fins[-1] >= plafond * 4 // 5:
        return coupe[:fins[-1]].rstrip()
    if " " in coupe:
        coupe = coupe.rsplit(" ", 1)[0].rstrip()
    return coupe + "…"


def _resume_public(article: Article) -> str:
    """Le résumé court et borné d'un article, ou "" si le titre suffit déjà.

    Règle de présentation commune à tous les niveaux : les détails ne sont plus réservés aux
    seuls critiques (les entrées orange restaient sans explication) et ne sont plus imprimés
    intégralement (le paragraphe OpenEMR mesurait 1 404 caractères). Un détail identique au
    titre, ou contenu dans celui-ci, n'est pas répété. VulnCheck préfixe son détail par sa
    provenance ; on la garde, on borne la description, et une provenance sans description
    dit explicitement que la source n'en fournit pas.
    """
    detail = _normaliser_titre(str(article.detail or ""))
    titre = _normaliser_titre(str(article.title or ""))
    if not detail:
        return ""
    bas = detail.casefold()
    titre_bas = titre.casefold()
    if bas == titre_bas or bas in titre_bas:
        return ""
    if article.source == SOURCE_VULNCHECK:
        morceaux = detail.split(" · ")
        if len(morceaux) >= 3 and morceaux[0].startswith("ajouté au KEV le "):
            provenance = " · ".join(morceaux[:3])
            parties = []
            absente = False
            for morceau in morceaux[3:]:
                if morceau.casefold().startswith(VULNCHECK_SANS_DESCRIPTION):
                    absente = True
                    break
                # Les enrichissements sont ajoutés après le détail par Mirage et CIRCL :
                # « 123 attempts · 2 sources (OffSeq honeypots) » ou « CVE-… : CIRCL : … ».
                if re.match(r"^(?:\d[\d,]* attempts\b|CVE-\d{4}-\d+: CIRCL\b)", morceau):
                    break
                parties.append(morceau)
            description = " · ".join(parties).strip()
            if not description:
                absente = True
            if absente:
                return _tronquer_resume(f"{provenance} — {VULNCHECK_SANS_DESCRIPTION}.")
            if description.casefold() in titre_bas:
                # Le titre porte déjà l'explication : ne pas la répéter après la provenance.
                return _tronquer_resume(provenance)
            detail = f"{provenance} — {description}"
    return _tronquer_resume(detail)


def render_html(groups: dict[str, list[Article]], errors: list[str],
                stats: dict | None = None,
                reminders: list[dict] | None = None, vendors: list[dict] | None = None,
                *, max_articles: int | None = None,
                silent: list[tuple[str, int]] | None = None,
                fresh: set[str] | None = None,
                source_states: list[dict] | None = None,
                 moved_states: list[dict] | None = None,
                 sources_attempted: int | None = None,
                 cache_notices: list[str] | None = None,
                 source_outcomes: list[SourceOutcome] | None = None,
                 partage: dict | None = None) -> str:
    e = html.escape
    c = compute_totals(groups, total_sources=sources_attempted)
    displayed = limit_for_email(groups, max_articles)
    # Compromis : les rubriques pays et stack font remonter jusqu'a quatre articles chacune, dans
    # la limite d'un budget de 24, pour ne jamais citer un lien absent de la liste affichee.
    displayed = inject_section_articles(groups, displayed)
    shown = sum(len(v) for v in displayed.values())
    if partage is None:
        partage = construire_partage(groups, max_articles=max_articles)
    parts = [
        '<!DOCTYPE html>',
        '<html lang="en"><head><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width, initial-scale=1">'
        + '<title>Cyber security watch</title></head>'
        + '<body style="font-family:Arial,sans-serif;color:#333;line-height:1.5;max-width:900px;margin:auto">',
        '<h1 style="color:#d9534f;border-bottom:2px solid #d9534f;text-align:center">🛡️ Cyber security &amp; OSINT watch</h1>',
        '<div style="background:#f8f9fa;padding:10px;border-radius:5px;border:1px solid #ddd">'
        f"<b>📊 Dashboard</b><br>{c['total']} item(s) · {WINDOW_HOURS} h window · "
        f"{c['active_sources']}/{c['total_sources']} sources active · {c['cves']} distinct CVE(s)<br>"
        f"🔴 Critical: {c['critical']} · 🟠 Important: {c['important']}<br>"
        # Chaque mesure reste d'un bloc, et le séparateur est insécable : sans cela, la
        # dernière ligne du tableau commençait par un « · » orphelin sur écran étroit.
        f'<span style="white-space:nowrap">🔥 CVE exploited by ransomware: '
        f"{c['cves_ransomware']}</span>&nbsp;· "
        f'<span style="white-space:nowrap">🏴‍☠️ Cyberattacks recorded (Ransomware.live): '
        f"{c['attacks']}</span>&nbsp;· "
        f'<span style="white-space:nowrap">⚡ Items reporting a campaign: '
        f"{c['campaigns']}</span>&nbsp;· "
        f'<span style="white-space:nowrap">🌍 IBM countries flagged: '
        f"{c['countries']}/{len(COUNTRIES)}</span></div>",
    ]
    if c["ttp_top"] or c["actor_top"]:
        details = []
        if c["ttp_top"]:
            details.append("TTP: " + ", ".join(f"{tid} ({n})" for tid, n in c["ttp_top"]))
        if c["actor_top"]:
            details.append("Actors: " + ", ".join(f"{name} ({n})" for name, n in c["actor_top"]))
        parts.append('<p style="font-size:12px;color:#555">' + e(" · ".join(details)) + "</p>")
    if shown < c["total"]:
        parts.append(
            '<p style="background:#eef4ff;padding:8px;border-radius:4px;font-size:12px">'
            f"✂️ {c['total']} items collected, {shown} displayed: "
            "the lowest-priority entries are hidden to avoid e-mail truncation."
            "</p>"
        )
    if errors:
        parts.append(
            '<p style="background:#fff3cd;padding:8px;border-radius:4px">⚠️ Sources in error: '
            + e(" ; ".join(errors))
            + "</p>"
        )
    if cache_notices:
        parts.append(
            '<p style="background:#fff3cd;padding:8px;border-radius:4px">'
            "🗃️ Cache fallback: " + e(" ; ".join(cache_notices)) + "</p>"
        )
    if source_outcomes:
        parts.append(
            '<p style="background:#eef4ff;padding:8px;border-radius:4px;font-size:12px">'
            "📋 Source health: " + e(_resume_sante_sources(source_outcomes)) + "</p>"
        )
    if silent:
        parts.append(
            '<p style="background:#fff3cd;padding:8px;border-radius:4px;font-size:12px">🔇 Silent sources '
            '(feed still answering, beyond its expected cadence): '
            + e(", ".join(f"{nom} ({age} d, cadence {cadence})"
                          for nom, age, cadence in silent[:10]))
            + "</p>"
        )
    if source_states:
        # État durable : ces sources échouent run après run, ce n'est plus un incident isolé.
        morceaux = []
        for s in source_states[:10]:
            libelle = e(source_label(s))
            # Le bot n'a pas su retrouver l'adresse : on donne la recherche à faire à la main.
            if s.get("statut") == "dead" and not s.get("candidat"):
                lien = e(feed_search_url(s.get("nom", "")), quote=True)
                morceaux.append(f'{libelle} <a href="{lien}" target="_blank" '
                                f'rel="noopener noreferrer">search</a>')
            else:
                morceaux.append(libelle)
        parts.append(
            '<p style="background:#f8d7da;padding:8px;border-radius:4px">🚫 Broken sources '
            '(consecutive failures, not a one-off): '
            + ", ".join(morceaux)
            + "</p>"
        )
    if moved_states:
        # Ces flux répondent parfaitement, mais depuis une autre adresse : rien de cassé.
        parts.append(
            '<p style="background:#fff3cd;padding:8px;border-radius:4px">↪ Moved feeds '
            '(still answering, from a new address): '
            + e(", ".join(source_label(s) for s in moved_states[:10]))
            + "</p>"
        )

    parts.append('<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:24px">🚨 Top priorities today</h2>')
    # Les trois sections ci-dessous ne doivent citer que des articles reellement affiches plus bas :
    # elles renvoient vers leur entree complete, qui n'existerait pas si le plafond l'avait coupee.
    top = top_priorities(displayed)
    # Les entrées déjà citées en tête ne sont plus détaillées dans leur rubrique : le lecteur
    # les a lues trois lignes plus haut, et la répétition coûtait une dizaine de lignes.
    top_links = {a.link for a in top}
    if top:
        parts.append("<ul>")
        for a in top:
            m = _metrics(a)
            metr = f' <small style="color:#666">[{e(m)}]</small>' if m else ""
            qual = _qualifiers(a)
            qual_html = f' <small>{e(qual)}</small>' if qual else ""
            cve_html = f'<br><small>{_cve_links_html(a.cves[0])}</small>' if a.cves else ""
            # Un résumé court, unique et borné, pour chaque priorité citée en tête.
            resume = _resume_public(a)
            detail_html = f'<br><small>{e(resume)}</small>' if resume else ""
            parts.append(
                f'<li style="margin-bottom:6px"><b>{e(_badges(a))}</b> '
                f'{_lien_html(a.link, a.title)}{_etiquette_langue(a.title)}{metr} '
                f'<small>({e(a.source)})</small>{detail_html}{qual_html}{cve_html}</li>'
            )
        parts.append("</ul>")
    else:
        parts.append("<p>✅ Nothing critical or important today.</p>")

    if reminders:
        parts.append(
            '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:24px">'
            "🔁 Still relevant</h2><ul>"
        )
        for r in reminders:
            cve = e(r["cve"])
            parts.append(
                f'<li style="margin-bottom:6px"><b>{cve}</b> · {e(_reminder_line(r))}'
                f'<br><small>{_cve_links_html(r["cve"])}</small></li>'
            )
        parts.append("</ul>")

    last_category = None
    for source, articles in displayed.items():
        if articles[0].category != last_category:
            last_category = articles[0].category
            parts.append(
                '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
                f"{e(last_category)}</h2>"
            )
        total_source = len(groups[source])
        label = (f"{source} ({len(articles)}/{total_source})"
                 if len(articles) < total_source else f"{source} ({len(articles)})")
        href = ORCA_REPOSITORY if source == SOURCE_ORCA else SOURCE_LINKS.get(source)
        if href:
            parts.append(
                '<h3 style="color:#0275d8;margin-bottom:4px">'
                f'<a href="{e(href, quote=True)}" style="color:#0275d8;text-decoration:none" '
                f'target="_blank" rel="noopener noreferrer">{e(label)}</a></h3><ul>'
            )
        else:
            parts.append(f'<h3 style="color:#0275d8">{e(label)}</h3><ul>')
        for a in articles:
            if a.link in top_links:
                parts.append(
                    f'<li style="margin-bottom:4px;color:#888">↑ '
                    f'{_lien_html(a.link, a.title)} <small>(listed above)</small></li>')
                continue
            badges = _badges(a)
            tag = f"<b>{e(badges)}</b> " if badges else ""
            m = _metrics(a)
            metr = f' <small style="color:#666">[{e(m)}]</small>' if m else ""
            # Même règle pour tous les niveaux : un résumé court, ni absent ni fleuve.
            resume = _resume_public(a)
            detail = f"<br><small>{e(resume)}</small>" if resume else ""
            qual = _qualifiers(a)
            qual_html = f" <small>{e(qual)}</small>" if qual else ""
            also = ("<br><small>Also covered by: " + ", ".join(
                f'{_lien_html(link, src)}'
                for src, link in a.also_covered) + "</small>") if a.also_covered else ""
            if a.orca:
                infos = a.orca
                preuve = (f"Orca AI Incident Archive ({ORCA_LICENSE}) · {infos['kind']} · "
                          f"confidence {infos['confidence']} · version {infos['version']} · "
                          f"commit {infos['commit'][:12]}")
                sources = " · ".join(_lien_html(src["url"], src["label"] or src["url"])
                                     for src in infos.get("sources", []))
                detail += f"<br><small>{e(preuve)} · Sources: {sources}</small>"
            parts.append(
                f'<li style="margin-bottom:10px">{tag}'
                f'{"🆕 " if a.link in (fresh or ()) else ""}'
                f'{_lien_html(a.link, a.title)}{_etiquette_langue(a.title)}{metr}{detail}{qual_html}{also}</li>'
            )
        parts.append("</ul>")

    stack_blocks = stack_sections(displayed)
    parts.append(
        '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
        f"🧰 Your stack ({e(' · '.join(STACK_PRODUCTS))})</h2>"
    )
    if stack_blocks:
        for name, items in stack_blocks:
            parts.append(f'<h3 style="color:#0275d8">{e(name)} ({len(items)})</h3><ul>')
            for a in items:
                parts.append(
                    f'<li style="margin-bottom:4px">{e(_badges(a))} '
                    f'{_lien_html(a.link, a.title)} <small>({e(a.source)})</small></li>'
                )
            parts.append("</ul>")
    else:
        parts.append(
            '<p style="font-size:12px;color:#777">No security item about your stack in this '
            "window.</p>"
        )

    blocks = country_sections(displayed)
    parts.append(
        '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
        "🌍 European focus (IBM footprint)</h2>"
    )
    if blocks:
        total_country_items = sum(len(v) for _, v in blocks)
        parts.append(
            '<p style="font-size:11px;color:#888">'
            f"{total_country_items} item(s) across {len(blocks)} of {len(COUNTRIES)} countries where IBM "
            "operates an entity or an office. The full entry is listed in the sections above.</p>"
        )
        # Les pays et leurs compteurs restent visibles — c'est ce qui donne la carte du jour —
        # mais les titres ne sont plus recopiés : ils viennent tous des rubriques ci-dessus.
        resume = " · ".join(
            f"{COUNTRIES[code]['flag']} {e(COUNTRIES[code]['name'])} ({len(items)})"
            for code, items in blocks)
        parts.append(f'<p style="font-size:13px">{resume}</p>')
        exemples = [a for _, items in blocks for a in items][:3]
        if exemples:
            parts.append('<ul style="font-size:12px;color:#555">')
            for a in exemples:
                parts.append(
                    f"<li>{_lien_html(a.link, a.title)} <small>({e(a.source)})</small></li>")
            parts.append("</ul>")
    else:
        parts.append(
            '<p style="font-size:12px;color:#777">No item mentioned an IBM country in this window.</p>'
        )
    if LANGUES_ECARTEES:
        detail = ", ".join(f"{nom} ({n})" for nom, n in LANGUES_ECARTEES.items())
        parts.append(
            '<p style="font-size:11px;color:#888">🌐 Titles in a script we cannot read were '
            f"dropped: {e(detail)}</p>"
        )
    if SHOW_COUNTRY_LINKS:
        # Vingt-huit lignes identiques chaque matin ne disaient rien de la journée : la liste
        # complète vit dans SOURCES.md, où elle est tenue à jour.
        parts.append(
            '<p style="font-size:12px;color:#555;margin:18px 0 4px">'
            "🏛️ National CERT &amp; trusted sources: "
            f'<a href="{SOURCES_URL}" target="_blank" rel="noopener noreferrer">SOURCES.md</a>'
            "</p>"
        )

    if vendors:
        items = " · ".join(e(_vendor_line(f)) for f in vendors)
        parts.append(
            '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">'
            f"🏢 Exploited by vendor ({VENDORS_DAYS} d, KEV — not attack counts)</h2>"
            f'<p style="font-size:13px">{items}</p>'
        )
    if stats:
        parts.append(
            '<h2 style="color:#222;border-bottom:1px solid #ccc;margin-top:28px">📈 Trend</h2>'
            f'<p style="font-size:13px">Previous 7 days: {e(trend_line(stats))}</p>'
        f'<p style="font-size:12px;color:#666">{e(sources_line(stats))}</p>'
        )
    parts.append(_partage_bloc_html(partage))
    parts.append(
        '<div style="margin-top:26px;padding:12px;background:#f8f9fa;'
        'border-top:3px solid #d9534f;text-align:center">'
        '<p style="margin:0;font-size:15px;color:#333">Generated automatically by SecDailyBrief</p>'
        # La légende et la liste des sources vivaient en tête, identiques chaque matin, sur une
        # trentaine de lignes. Elles tiennent désormais en un lien, au pied.
        '<p style="margin:6px 0 0;font-size:11px;color:#888">'
        "🔴 critical · 🟠 important · 🎯 stack or product · 💥 exploitation technique · "
        "TTP = MITRE ATT&amp;CK · EPSS = exploitation probability · CVSS = severity. "
        f'Every source, and why some were refused: '
        f'<a href="{SOURCES_URL}" target="_blank" rel="noopener noreferrer">SOURCES.md</a>'
        "</p></div></body></html>"
        )
    return "\n".join(parts)


def render_text(groups: dict[str, list[Article]], errors: list[str],
                stats: dict | None = None,
                reminders: list[dict] | None = None, vendors: list[dict] | None = None,
                *, max_articles: int | None = None,
                silent: list[tuple[str, int]] | None = None,
                fresh: set[str] | None = None,
                source_states: list[dict] | None = None,
                 moved_states: list[dict] | None = None,
                 sources_attempted: int | None = None,
                 cache_notices: list[str] | None = None,
                 source_outcomes: list[SourceOutcome] | None = None,
                 partage: dict | None = None) -> str:
    c = compute_totals(groups, total_sources=sources_attempted)
    displayed = limit_for_email(groups, max_articles)
    # Compromis : les rubriques pays et stack font remonter jusqu'a quatre articles chacune, dans
    # la limite d'un budget de 24, pour ne jamais citer un lien absent de la liste affichee.
    displayed = inject_section_articles(groups, displayed)
    shown = sum(len(v) for v in displayed.values())
    if partage is None:
        partage = construire_partage(groups, max_articles=max_articles)
    lines = [
        f"{c['total']} item(s) over {WINDOW_HOURS} h · "
        f"{c['active_sources']}/{c['total_sources']} sources active · "
        f"{c['cves']} CVE · critical: {c['critical']} · "
        f"important: {c['important']} · CVE ransomware: {c['cves_ransomware']} · "
        f"cyberattacks recorded: {c['attacks']} · "
        f"IBM countries flagged: {c['countries']}/{len(COUNTRIES)}"
    ]
    if c["ttp_top"] or c["actor_top"]:
        details = []
        if c["ttp_top"]:
            details.append("TTP: " + ", ".join(f"{tid} ({n})" for tid, n in c["ttp_top"]))
        if c["actor_top"]:
            details.append("Actors: " + ", ".join(f"{name} ({n})" for name, n in c["actor_top"]))
        lines.append(" · ".join(details))
    if shown < c["total"]:
        lines.append(f"({c['total']} items collected, {shown} displayed: "
                     "the lowest-priority ones are hidden to avoid truncation.)")
    if errors:
        lines.append("Sources in error: " + " ; ".join(errors))
    if cache_notices:
        lines.append("Cache fallback: " + " ; ".join(cache_notices))
    if source_outcomes:
        lines.append("Source health: " + _resume_sante_sources(source_outcomes))
    if silent:
        lines.append("Silent sources (feed still answering, beyond its expected cadence): "
                     + ", ".join(f"{nom} ({age} d, cadence {cadence})"
                                 for nom, age, cadence in silent[:10]))
    if source_states:
        morceaux = []
        for s in source_states[:10]:
            libelle = source_label(s)
            if s.get("statut") == "dead" and not s.get("candidat"):
                libelle += f" [search: {feed_search_url(s.get('nom', ''))}]"
            morceaux.append(libelle)
        lines.append("Broken sources (consecutive failures, not a one-off): "
                     + ", ".join(morceaux))
    if moved_states:
        lines.append("Moved feeds (still answering, from a new address): "
                     + ", ".join(source_label(s) for s in moved_states[:10]))
    top = top_priorities(displayed)
    if top:
        lines.append("\n##### TOP PRIORITIES TODAY #####")
        for a in top:
            m = _metrics(a)
            qual = _qualifiers(a)
            extra = f" [{qual}]" if qual else ""
            cve_extra = f"\n  {_cve_links_text(a.cves[0])}" if a.cves else ""
            lines.append(
                f"- {_badges(a)} {a.title}{f' [{m}]' if m else ''}{extra}\n  {a.link}{cve_extra}"
            )
    if reminders:
        lines.append("\n##### STILL RELEVANT #####")
        for r in reminders:
            lines.append(f"- {r['cve']} · {_reminder_line(r)}\n  {_cve_links_text(r['cve'])}")
    last_category = None
    for source, articles in displayed.items():
        if articles[0].category != last_category:
            last_category = articles[0].category
            lines.append(f"\n##### {last_category.upper()} #####")
        total_source = len(groups[source])
        label = (f"{source} ({len(articles)}/{total_source})"
                 if len(articles) < total_source else f"{source} ({len(articles)})")
        lines.append(f"\n== {label} ==")
        for a in articles:
            badges, m = _badges(a), _metrics(a)
            qual = _qualifiers(a)
            lines.append(
                f"- {badges + ' ' if badges else ''}{'🆕 ' if a.link in (fresh or ()) else ''}{a.title}{f' [{m}]' if m else ''}"
                f"{f' [{qual}]' if qual else ''}\n  {a.link}"
                + (f"\n  Also covered by: {', '.join(f'{src} ({link})' for src, link in a.also_covered)}"
                   if a.also_covered else "")
            )
            if a.orca:
                infos = a.orca
                lines.append(f"  {a.detail}")
                lines.append(
                    f"  Source: Orca AI Incident Archive ({ORCA_LICENSE}) · {infos['kind']} · "
                    f"confidence {infos['confidence']} · version {infos['version']} · "
                    f"commit {infos['commit'][:12]}")
                for src in infos.get("sources", []):
                    # Le libelle peut deja finir par une ellipse : pas de deux-points orphelin.
                    # L'URL passe sur sa propre ligne, ce qui reste lisible dans le PDF.
                    lines.append(f"  - {src['label'] or 'Source'}")
                    lines.append(f"    {src['url']}")

    stack_blocks = stack_sections(displayed)
    lines.append("\n##### YOUR STACK (" + " · ".join(STACK_PRODUCTS).upper() + ") #####")
    if stack_blocks:
        for name, items in stack_blocks:
            lines.append(f"\n-- {name} ({len(items)}) --")
            for a in items:
                lines.append(f"- {_badges(a)} {a.title} ({a.source})\n  {a.link}")
    else:
        lines.append("No security item about your stack in this window.")

    blocks = country_sections(displayed)
    lines.append("\n##### EUROPEAN FOCUS (IBM FOOTPRINT) #####")
    if blocks:
        for code, items in blocks:
            info = COUNTRIES[code]
            lines.append(f"\n-- {info['flag']} {info['name']} ({len(items)}) --")
            for a in items:
                lines.append(f"- {_badges(a)} {a.title} ({a.source})\n  {a.link}")
    else:
        lines.append("No item mentioned an IBM country in this window.")
    if SHOW_COUNTRY_LINKS:
        lines.append("\n##### NATIONAL CERT & TRUSTED SOURCES #####")
        for _code, info in COUNTRIES.items():
            lines.append(f"{info['flag']} {info['name']} — {_country_links_text(info)}")

    if vendors:
        lines.append(f"\n##### EXPLOITED BY VENDOR ({VENDORS_DAYS} D, KEV — NOT ATTACK COUNTS) #####")
        lines.append(" · ".join(_vendor_line(f) for f in vendors))
    if stats:
        lines.append("\n##### TREND (previous 7 days) #####\n" + trend_line(stats)
                     + "\n" + sources_line(stats))
    lines.append("\n" + "-" * 58)
    lines.append("Generated automatically by SecDailyBrief")
    lines.append(_partage_bloc_texte(partage))
    return "\n".join(lines)


# --- Envoi -------------------------------------------------------------------
def _valider_securite_smtp() -> None:
    """Refuse une valeur inconnue au lieu de retomber silencieusement sur SSL."""
    if SMTP_SECURITY not in ("ssl", "starttls"):
        raise SystemExit(
            f"SMTP_SECURITY={SMTP_SECURITY!r} invalide : valeurs acceptees : ssl, starttls")


def validate_config(smtp_requis: bool = True) -> tuple[str, str, str] | None:
    """Verifie la configuration d'envoi ; sans SMTP demande, rend None sans rien exiger.

    Le mode alerte doit pouvoir livrer par webhook seul : exiger le mot de passe SMTP alors
    que le courriel est decoche faisait echouer `main_alert` avant toute collecte.
    """
    if not smtp_requis:
        return None
    _valider_securite_smtp()
    # `_secret` : les valeurs peuvent avoir ete retirees de l'environnement par le lanceur.
    missing = [cle for cle in ("EMAIL_USER", "EMAIL_PASSWORD", "RECIPIENT_EMAIL")
               if not _secret(cle)]
    if missing:
        raise SystemExit(f"Missing environment variable(s): {', '.join(missing)}")
    sender = _secret("EMAIL_USER").strip()
    recipient = _secret("RECIPIENT_EMAIL").strip()
    for value in (sender, recipient):
        if "\r" in value or "\n" in value:
            raise SystemExit("Invalid e-mail address: line breaks are forbidden")
    return sender, _secret("EMAIL_PASSWORD"), recipient


def _mime_part(body: str, subtype: str) -> MIMEText:
    """Partie MIME du message.

    En 8bit les octets UTF-8 partent tels quels ; en base64 (défaut de Python) ils sont réencodés
    et le message final pèse ~40 % de plus. Gmail accepte les deux (8BITMIME).
    """
    if EMAIL_ENCODING == "base64":
        return MIMEText(body, subtype, "utf-8")
    charset = Charset("utf-8")
    charset.body_encoding = None   # None = pas d'encodage -> Content-Transfer-Encoding: 8bit
    return MIMEText(body, subtype, charset)


def build_message(sender: str, recipient: str, subject: str,
                  html_body: str, text_body: str) -> MIMEMultipart:
    """Construit le message complet (séparé de l'envoi pour pouvoir le mesurer)."""
    msg = MIMEMultipart("alternative")
    msg["Subject"], msg["From"], msg["To"] = subject, sender, recipient
    msg["Date"] = formatdate(localtime=True)
    # Pas de domaine invente : `noursecbot.local` est un domaine mDNS qui n'existe pas, et
    # certains filtres le penalisent. Sans argument, `make_msgid` prend le nom de la machine.
    msg["Message-ID"] = make_msgid()
    msg.attach(_mime_part(text_body, "plain"))
    msg.attach(_mime_part(html_body, "html"))  # le HTML en dernier = version préférée
    return msg


class LivraisonIncertaine(RuntimeError):
    """Le serveur a peut-etre accepte le message : reessayer aveuglement peut dupliquer."""


def _pieces_du_message(msg) -> list[str]:
    pieces = []
    for part in msg.walk():
        if part.get_content_disposition() != "attachment":
            continue
        sous_type = re.sub(r"[^a-z0-9]+", "-", part.get_content_subtype().lower()).strip("-")
        pieces.append(sous_type or "piece")
    return pieces


def _noter_livraison_email(pieces: list[str], etat: str) -> None:
    _ajouter_livraison("email", "message", etat)
    for sous_type in pieces:
        _ajouter_livraison("email", f"attachment:{sous_type}", etat)


def send_email(config: tuple[str, str, str], subject: str, html_body: str, text_body: str,
               *, copie: str | None = None) -> None:
    pieces: list[str] = []
    try:
        msg = build_message(config[0], config[2], subject, html_body, text_body)
        pieces = _pieces_du_message(msg)
    except Exception:
        _ajouter_livraison("email", "message", "failed")
        raise
    try:
        _envoyer_email(config, subject, html_body, text_body, copie=copie, msg=msg)
    except LivraisonIncertaine:
        _noter_livraison_email(pieces, "uncertain")
        raise
    except Exception:
        _noter_livraison_email(pieces, "failed")
        raise
    else:
        _noter_livraison_email(pieces, "delivered")


def _envoyer_email(config: tuple[str, str, str], subject: str, html_body: str, text_body: str,
                   *, copie: str | None = None, msg=None) -> None:
    sender, password, recipient = config
    if msg is None:
        msg = build_message(sender, recipient, subject, html_body, text_body)

    _valider_securite_smtp()

    context = ssl.create_default_context()
    last_error: Exception | None = None
    for attempt in range(1, 4):
        serveur = None
        try:
            # Phase 1 : connexion et authentification. Un echec ici est certain : rien n'est parti.
            if SMTP_SECURITY == "starttls":
                serveur = smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30)
                serveur.starttls(context=context)
            else:
                serveur = smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30, context=context)
            serveur.login(sender, password)
        except smtplib.SMTPAuthenticationError:
            log.error("SMTP authentication refused: check EMAIL_USER / EMAIL_PASSWORD "
                      "(Gmail app password)")
            raise
        except (smtplib.SMTPException, OSError) as exc:
            last_error = exc
            log.warning("E-mail delivery: attempt %d/3 failed (%s)", attempt, exc)
            if serveur is not None:
                with contextlib.suppress(Exception):
                    serveur.close()
            if attempt < 3:
                time.sleep(5 * attempt)
            continue
        # Phase 2 : le corps. Un refus explicite n'a rien livre ; une coupure apres DATA est
        # incertaine : le serveur a pu accepter le message avant que la confirmation n'arrive.
        corps_en_cours = False
        try:
            code, reponse = serveur.mail(sender)
            if code != 250:
                raise smtplib.SMTPSenderRefused(code, reponse, sender)
            code, reponse = serveur.rcpt(recipient)
            if code not in (250, 251):
                raise smtplib.SMTPRecipientsRefused({recipient: (code, reponse)})
            corps_en_cours = True
            code, reponse = serveur.data(msg.as_bytes(policy=email_policy.SMTP))
            if code != 250:
                raise smtplib.SMTPDataError(code, reponse)
        except (smtplib.SMTPDataError, smtplib.SMTPRecipientsRefused,
                smtplib.SMTPSenderRefused) as exc:
            last_error = exc
            log.warning("E-mail delivery: attempt %d/3 failed (%s)", attempt, exc)
            if attempt < 3:
                time.sleep(5 * attempt)
            continue
        except (smtplib.SMTPException, OSError) as exc:
            if corps_en_cours:
                raise LivraisonIncertaine(f"livraison incertaine ({type(exc).__name__})") from exc
            last_error = exc
            log.warning("E-mail delivery: attempt %d/3 failed (%s)", attempt, exc)
            if attempt < 3:
                time.sleep(5 * attempt)
            continue
        finally:
            with contextlib.suppress(Exception):
                serveur.close()
        with contextlib.suppress(Exception):
            serveur.quit()
        log.info("E-mail sent successfully.")
        if copie:
            # H-2 : la copie de ce qui vient de partir, pour que « Ouvrir le rapport »
            # ouvre quelque chose. Un echec d'ecriture est deja avale par l'aide.
            ecrire_copie_rapport(html_body, text_body, nom=copie)
        return
    if last_error is not None:
        raise last_error

def ecrire_copie_rapport(html_report: str, text_report: str,
                         dossier: str | Path = ".", nom: str = "rapport") -> list[Path]:
    """Écrit une copie du rapport envoyé : `rapport.html` et `rapport.txt`.

    L'application offrait « Ouvrir le rapport » alors qu'aucun rapport envoyé n'était gardé :
    le bouton ouvrait l'aperçu du jour, ou rien du tout. Une copie du dernier envoi reste dans
    le dossier de travail (celui où tourne le moteur). Un échec d'écriture est journalisé et ne
    remet pas en cause l'envoi, qui a déjà eu lieu.
    """
    ecrits: list[Path] = []
    dossier = Path(dossier)
    for extension, corps in ((".html", html_report), (".txt", text_report)):
        chemin = dossier / f"{nom}{extension}"
        try:
            _write_text_atomic(chemin, corps)
        except OSError as exc:
            log.warning("Copie du rapport non ecrite (%s) : %s", chemin, exc)
            continue
        ecrits.append(chemin)
    return ecrits


def _write_text_atomic(chemin: Path, contenu: str) -> None:
    """Ecrit un texte par un provisoire unique puis `os.replace`.

    `Path.write_text` suit un lien symbolique et tronque sa cible : un `rapport.html`
    remplace par un lien ecrivait hors du dossier de travail. Le renommage remplace le
    lien lui-meme, jamais ce qu'il designe.
    """
    provisoire = ""
    try:
        fd, provisoire = tempfile.mkstemp(prefix=chemin.name + ".", suffix=".tmp",
                                          dir=chemin.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as flux:
            flux.write(contenu)
            flux.flush()
            os.fsync(flux.fileno())
        # Sous Windows, un lecteur qui tient encore la destination (Bloc-notes, indexeur,
        # antivirus) fait echouer os.replace avec PermissionError. Quelques reprises breves
        # suffisent quand le verrou est passager ; l'ancien fichier reste intact sinon.
        for tentative in range(5):
            try:
                os.replace(provisoire, chemin)
                break
            except PermissionError:
                if tentative == 4:
                    raise
                time.sleep(0.05)
    except BaseException:
        if provisoire:
            with contextlib.suppress(OSError):
                os.unlink(provisoire)
        raise


# --- Programme principal -----------------------------------------------------
#: En dessous, « 5 000 » est souvent un nombre d'essais ou de clients d'un produit : le seuil
#: garde la mesure pour les vraies fuites de masse.
AMPLEUR_MINIMUM = _env_int("AMPLEUR_MINIMUM", 10_000, 0)
#: Nombre eventuellement suivi d'une echelle (« 3 Million », « 13,3 millions », « 850 k »).
_RE_NOMBRE = re.compile(
    r"(?P<nombre>\d[\d\s.,]{0,14})\s*"
    r"(?P<echelle>milliards?|billions?|millions?|milliers?|thousands?|k)?(?![\w])",
    re.IGNORECASE)
#: Un identifiant CVE contient des chiffres qui n'annoncent aucune fuite (« CVE-2026-163969 »
#: donnait 163 969 personnes exposees des que le titre parlait de « users » un peu plus loin).
_RE_CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
#: Ce qui, juste apres, designe des donnees personnelles exposees.
_RE_UNITE = re.compile(
    r"\b(personnes?|people|users?|utilisateurs?|comptes?|accounts?|clients?|customers?|"
    r"records?|enregistrements?|fiches?|dossiers?|doctors?|docteurs?|m[eé]decins?|patients?|"
    r"employees?|salari[eé]s?|subscribers?|abonn[eé]s?|emails?|e-mails?|adresses|"
    r"identifiants|credentials|passwords?|mots de passe)\b",
    re.IGNORECASE)
_ECHELLES = {"millier": 1_000, "milliers": 1_000, "thousand": 1_000, "thousands": 1_000,
             "k": 1_000, "million": 1_000_000, "millions": 1_000_000,
             "milliard": 1_000_000_000, "milliards": 1_000_000_000,
             "billion": 1_000_000_000, "billions": 1_000_000_000}
#: Fenetre de lecture apres le nombre : « 3 Million Customer Records » separe le nombre de son
#: unite par deux mots. Plus loin, le nombre parle d'autre chose.
AMPLEUR_FENETRE = 42


def _nombre_texte(brut: str) -> float | None:
    """« 13.3 », « 849,845 », « 1 234 567 », « 3,5 » -> nombre."""
    texte = brut.strip().replace(" ", "").replace("\u00a0", "").rstrip(".,")
    if not texte or not re.fullmatch(r"[\d.,]+", texte):
        return None
    # 849,845 ou 1.234.567 : separateurs de milliers repetes, jamais des decimales.
    if re.fullmatch(r"\d{1,3}([.,]\d{3})+", texte):
        return float(re.sub(r"[.,]", "", texte))
    if "," in texte and "." in texte:
        texte = texte.replace(".", "").replace(",", ".")
    else:
        texte = texte.replace(",", ".")
    try:
        return float(texte)
    except ValueError:
        # « 7.4.1 » est une version, pas une quantite : on ne devine pas.
        return None


def extraire_ampleur(titre: str) -> int:
    """Personnes, comptes ou fiches annonces comme exposes dans un titre (0 si muet).

    « Prada Data Breach Allegedly Exposes Over 3 Million Customer Records » -> 3 000 000 ;
    « ShopWeDo fuite 3 millions de fiches clients » -> 3 000 000. Sert au classement : une
    fuite de 13 millions de personnes ne doit pas se ranger derriere une alerte de 5 000
    comptes simplement parce que le poids de la source est le meme.
    """
    texte = _RE_CVE_ID.sub(" ", titre or "")
    meilleur = 0
    for trouve in _RE_NOMBRE.finditer(texte):
        valeur = _nombre_texte(trouve.group("nombre"))
        if valeur is None or valeur < 1:
            continue
        echelle = (trouve.group("echelle") or "").lower()
        if echelle in _ECHELLES:
            valeur *= _ECHELLES[echelle]
        fenetre = texte[trouve.end():trouve.end() + AMPLEUR_FENETRE]
        if not _RE_UNITE.search(fenetre):
            # « 3,4 % des clients » ou « 25 vulnérabilités » n'annoncent pas une fuite de masse.
            continue
        meilleur = max(meilleur, int(valeur))
    return meilleur


def _ampleur_lisible(nombre: int) -> str:
    """13 300 000 -> « 13,3 M » ; 3 000 000 -> « 3 M » ; 849 845 -> « 850 k »."""
    def _coupe(valeur: float) -> str:
        texte = f"{valeur:.1f}".removesuffix(".0")
        return texte.replace(".", ",")
    if nombre >= 1_000_000_000:
        return f"{_coupe(nombre / 1_000_000_000)} Md"
    if nombre >= 1_000_000:
        return f"{_coupe(nombre / 1_000_000)} M"
    if nombre >= 1_000:
        return f"{nombre // 1_000} k"
    return str(nombre)


def group_articles(results) -> tuple[dict[str, list[Article]], list[str]]:
    """Déduplique (liens et CVE) et regroupe par source. Retourne (groupes, liens_à_mémoriser).

    Un article dont TOUTES les CVE ont déjà été montrées n'est pas affiché de nouveau : sa source est
    ajoutée à « Also covered by » sur les articles conservés qui portent ces CVE. Son lien est quand
    même mémorisé (sinon il reviendrait demain), car l'information a bien été livrée.
    """
    # Sources exclues des alertes en dernier : VulDB (poids 1) passe avant NVD/EUVD/RSS
    # dans la table des API ; sans ce tri stable, il devenait le représentant du CVE puis
    # son groupe était écarté des alertes, faisant perdre aussi l'article NVD plus fort.
    ordonnes = [a for articles, _ in results for a in articles]
    # En mode alerte, une divulgation officielle d'incident passe avant les autres copies
    # d'un même lien : sinon l'API Ransomware.live, collectée en premier, garde le lien et
    # l'alerte cite une source tierce. Le rapport quotidien garde son ordre d'origine.
    ordonnes.sort(key=lambda a: (a.source in SOURCES_SANS_ALERTE_SEULE,
                                  a.source not in SOURCES_EN_TETE,
                                  ALERT_MODE and not a.incident_officiel))
    groups: dict[str, list[Article]] = {}
    new_links: list[str] = []
    seen_links: set[str] = set()
    garde_par_lien: dict[str, Article] = {}
    unique: list[Article] = []
    cve_to_article: dict[str, Article] = {}

    for a in ordonnes:
        if a.link in seen_links:  # même lien publié par deux sources
            garde = garde_par_lien.get(a.link)
            if garde is not None and a.incident_officiel:
                # Le doublon non officiel peut gagner par son ordre d'arrivée ;
                # le drapeau officiel ne doit pas disparaître pour autant.
                garde.incident_officiel = True
            continue
        seen_links.add(a.link)
        garde_par_lien[a.link] = a
        new_links.append(a.link)
        cves = set(a.cves)
        if cves and cves.issubset(cve_to_article):
            # Un article peut couvrir les CVE de plusieurs articles conserves : il doit
            # annoter chacun d'eux, pas seulement celui de la premiere CVE triee.
            cibles = {id(cve_to_article[c]): cve_to_article[c] for c in cves}
            for target in cibles.values():
                if a.source != target.source and all(
                        s != a.source for s, _ in target.also_covered):
                    target.also_covered.append((a.source, a.link))
                if "⚡" in a.tags and "⚡" not in target.tags:
                    # l'article fusionné signalait une campagne active : l'article
                    # conservé en hérite
                    target.tags = f"{target.tags} ⚡".strip()
                    target.score += 3
                    target.severity = severity_badge(target.score)
                if a.incident_officiel:
                    # Une fusion par CVE ne doit pas perdre la divulgation officielle.
                    target.incident_officiel = True
            continue
        for c in cves:
            cve_to_article.setdefault(c, a)
        if not unique or unique[0].source != a.source:
            if unique:
                groups[unique[0].source] = unique
            unique = []
        unique.append(a)
    if unique:
        groups[unique[0].source] = unique
    # Ampleur annoncée par le titre : une fuite de 13 millions de personnes ne doit pas se
    # ranger derrière une alerte de 5 000 comptes simplement parce que le poids de la source
    # est le même. Le bonus reste modeste (1 à 3) : il départage, il ne fabrique pas d'alerte.
    for articles_groupe in groups.values():
        for a in articles_groupe:
            a.ampleur = extraire_ampleur(a.title)
            if a.ampleur < AMPLEUR_MINIMUM:
                continue
            a.score += 3 if a.ampleur >= 1_000_000 else (2 if a.ampleur >= 100_000 else 1)
            a.severity = severity_badge(a.score)
    return groups, new_links


def _orca_texte(valeur, limite: int = 1500) -> str:
    """Texte d'une fiche Orca, ramene sur une ligne, sans balises Markdown, et borne."""
    texte = re.sub(r"\*\*(.+?)\*\*", r"\1", str(valeur or ""))
    texte = re.sub(r"`([^`]+)`", r"\1", texte)
    texte = re.sub(r"\s+", " ", texte).strip()
    if len(texte) <= limite:
        return texte
    coupe = texte[:limite - 1].rstrip()
    if " " in coupe:
        coupe = coupe.rsplit(" ", 1)[0].rstrip()
    return coupe + "…"


def _orca_article(record, commit: str, version: str):
    """Convertit une fiche publique Orca en Article, ou None si elle n'est pas retenue.

    On ne reprend ni son score editorial ni ses liens comme liens d'article : la fiche
    renvoie vers sa page au commit gele, et ses sources restent dans `a.orca`.
    """
    if not isinstance(record, dict):
        return None
    if (record.get("kind") not in ("incident", "vulnerability")
            or record.get("confidence") not in ("A", "B")
            or record.get("disputed") is not False
            or record.get("ai_involvement") != "confirmed"):
        return None
    identifiant = record.get("id")
    chemin = record.get("path")
    if not isinstance(identifiant, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}-[a-z0-9][a-z0-9-]*", identifiant):
        return None
    if not isinstance(chemin, str) or not re.fullmatch(
            r"incidents/[0-9]{4}-[0-9]{2}/[a-z0-9][a-z0-9-]*\.md", chemin):
        return None
    try:
        date = datetime.strptime(str(record.get("date", "")), "%Y-%m-%d").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None
    if not isinstance(record.get("title"), str) or not isinstance(record.get("summary"), str):
        return None
    titre = _orca_texte(record.get("title"), 300)
    resume = _orca_texte(record.get("summary"), 1500)
    if not titre or not resume:
        return None
    sources = []
    brutes_sources = record.get("sources")
    if not isinstance(brutes_sources, list):
        return None
    for source in brutes_sources:
        if not isinstance(source, dict):
            continue
        url = source.get("url")
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            sources.append({"label": _orca_texte(source.get("label"), 80),
                            "url": url[:1000]})
    if not sources:
        return None
    gravite = record.get("severity")
    gravite = gravite if gravite in ("critical", "high", "medium", "low", "info") else "info"
    real_harm = record.get("real_harm")
    real_harm = real_harm if isinstance(real_harm, bool) else None
    bruts_types = record.get("type")
    types = (tuple(str(t)[:30] for t in bruts_types[:8] if isinstance(t, str))
             if isinstance(bruts_types, list) else ())
    ancre = quote(chemin, safe="/.-_")
    url_fiche = f"{ORCA_REPOSITORY}/blob/{commit}/{ancre}"
    article = Article(
        source=SOURCE_ORCA, title=titre, link=url_fiche, date=date,
        category=AI_AGENTS, detail=resume, cves=tuple(sorted(extract_cves(
            f"{titre} {resume}"))), atlas=detect_atlas(f"{titre} {resume}"), orca={
                "id": identifiant, "kind": record["kind"], "severity": gravite,
                "confidence": record["confidence"], "real_harm": real_harm,
                "types": types, "sources": sources, "version": version,
                "commit": commit, "license": ORCA_LICENSE,
            })
    article.orca["hash"] = _orca_hash(record)
    return article


def _orca_hash(record) -> str:
    """Empreinte stable d'une fiche : une correction change l'empreinte sans changer l'id."""
    canonique = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonique.encode("utf-8")).hexdigest()


def load_orca_state() -> dict:
    """Etat durable Orca ; un fichier absent ou abime est simplement un premier passage."""
    try:
        data = json.loads(Path(ORCA_STATE_FILE).read_text(encoding="utf-8"))
        vus = data.get("vus") if isinstance(data, dict) else None
        return dict(vus) if isinstance(vus, dict) else {}
    except (OSError, ValueError):
        return {}


def save_orca_state(vus: dict) -> None:
    """Ecrit apres livraison seulement : un echec d'envoi ne doit pas perdre les fiches."""
    _write_json_atomic(ORCA_STATE_FILE, {"schema": 1, "vus": dict(vus)})


def load_orca_alert_state() -> tuple[dict, bool]:
    """Etat des alertes Orca : (id -> empreinte, le fichier existait-il deja ?).

    Absent = premier passage : on amorce, rien n'est envoye. Present mais illisible :
    on le traite comme un etat lisible vide, pour re-signaler plutot que perdre.
    """
    chemin = Path(ORCA_ALERT_FILE)
    if not chemin.exists():
        return {}, False
    try:
        data = json.loads(chemin.read_text(encoding="utf-8"))
        vus = data.get("vus") if isinstance(data, dict) else None
        if not isinstance(vus, dict):
            raise ValueError("vus absent")
        return {str(k): str(v) for k, v in vus.items()}, True
    except (OSError, ValueError) as exc:
        log.error("Etat d'alerte Orca illisible (%s) : les nouveautes seront re-signalees", exc)
        return {}, True


def save_orca_alert_state(vus: dict) -> None:
    """Ecrit apres une livraison reussie (ou a l'amorcage) seulement."""
    _write_json_atomic(ORCA_ALERT_FILE, {"schema": 1, "vus": dict(vus)})


def _lire_orca(session) -> tuple[list, str, str, str | None]:
    """Lit l'instantane Orca au SHA courant, applique le filtre conservateur, rend tout.

    (fiches retenues, version, commit, erreur ou None). Le SHA est resolu puis l'URL
    brute est demandee a ce SHA precis.
    """
    entetes = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        entetes["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    try:
        reponse = session.get(ORCA_API, headers=entetes, timeout=TIMEOUT, stream=True)
        _verifier(reponse)
        commit = str(_json_borne(reponse).get("sha") or "")
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            return [], "", "", "Orca: commit main illisible"
        reponse = session.get(ORCA_RAW.format(commit=commit), headers=entetes,
                              timeout=TIMEOUT, stream=True)
        _verifier(reponse)
        donnees = _json_borne(reponse)
    except Exception as exc:  # noqa: BLE001 - frontiere : une source externe ne tue pas le run
        return [], "", "", f"Orca: {type(exc).__name__}: {exc}"[:200]
    if not isinstance(donnees, dict) or not isinstance(donnees.get("incidents"), list):
        return [], "", "", "Orca: format inattendu"
    if len(donnees["incidents"]) > ORCA_MAX_RECORDS:
        return [], "", "", "Orca: nombre de fiches au-dela du plafond"
    version = _orca_texte(donnees.get("version"), 40)
    if not version:
        return [], "", "", "Orca: version absente"
    fiches = []
    for record in donnees["incidents"]:
        try:
            article = _orca_article(record, commit, version)
        except (TypeError, ValueError, KeyError, OverflowError) as exc:
            log.warning("Orca: fiche ignoree (%s)", type(exc).__name__)
            continue
        if article is not None:
            fiches.append(article)
    return fiches, version, commit, None


def collecter_orca(session) -> tuple[list, dict | None, str | None]:
    """Lit l'instantane Orca au SHA courant et rend les fiches nouvelles a montrer.

    Le SHA est resolu puis l'URL brute est demandee a ce SHA precis. L'etat est
    volontairement separé de `seen.json` : le rapport quotidien a le sien, et le mode
    alerte a `collecter_orca_alertes` / `orca_alertes.json`. Le fichier d'etat n'est
    ecrit que par l'appelant, apres livraison reussie.
    """
    fiches, version, commit, erreur = _lire_orca(session)
    if erreur:
        return [], None, erreur
    anciens = load_orca_state()
    vus = {a.orca["id"]: a.orca["hash"] for a in fiches}
    initial = not anciens
    if initial:
        limite = datetime.now(timezone.utc).date() - timedelta(days=ORCA_INITIAL_DAYS)
        selection = [a for a in fiches if a.date.date() >= limite]
    else:
        selection = [a for a in fiches
                     if anciens.get(a.orca["id"]) != a.orca["hash"]]
    selection.sort(key=lambda a: a.date, reverse=True)
    selection = selection[:ORCA_MAX_ARTICLES]
    return selection, {"vus": vus, "anciens": anciens, "initial": initial,
                       "version": version, "commit": commit}, None


def collecter_orca_alertes(session) -> tuple[list | None, dict | None, str | None]:
    """Fiches Orca a alerter : criticite Orca critical/high, jamais notre score.

    Le filtre de la fiche (kind incident/vulnerabilite, confiance A/B, non contestee,
    IA confirmee) est deja applique par `_orca_article` ; seul `severity` Orca
    critical/high ajoute ici. Etat propre `orca_alertes.json`, distinct de l'etat du
    rapport : une fiche montree dans le rapport quotidien peut alerter, et inversement.
    Sans fichier d'etat : amorcage, on memorise sans envoyer. Une fiche nouvelle ou dont
    l'empreinte change (correction Orca) redevient une alerte.
    """
    fiches, version, commit, erreur = _lire_orca(session)
    if erreur:
        return None, None, erreur
    anciens, existe = load_orca_alert_state()
    qualifiantes = [a for a in fiches if a.orca.get("severity") in ORCA_ALERT_SEVERITIES]
    vus = {a.orca["id"]: a.orca["hash"] for a in qualifiantes}
    if not existe:
        return [], {"vus": vus, "anciens": {}, "initial": True,
                    "version": version, "commit": commit}, None
    nouvelles = [a for a in qualifiantes if anciens.get(a.orca["id"]) != a.orca["hash"]]
    nouvelles.sort(key=lambda a: a.date, reverse=True)
    return nouvelles, {"vus": vus, "anciens": anciens, "initial": False,
                       "version": version, "commit": commit}, None


# --- Dossiers d'incident : plusieurs redactions, un seul evenement ------------------------
# `group_articles` ne deduplique que par lien identique ou par CVE partagee. Deux redactions
# qui racontent le meme incident avec deux URL differentes restaient donc deux lignes, avec
# deux scores : mesure du 2 janvier 2027, le kit d'exploitation « d0wnp0ur » apparaissait cinq
# fois (BleepingComputer, Dark Web Informer, IT-Connect, Security Affairs, The Hacker News) et
# « nuclei » trois fois, sans qu'aucune ligne ne dise « cinq redactions ».
#
# L'inverse est aussi un piege : les agregateurs de fuites (Ransomware.live, RansomLook,
# Ransomfeed, ThreatCluster) republient la meme revendication depuis la meme source. Comptes
# naivement, ils feraient une corroboration de trois pour un fait qui n'a qu'une origine.
DOSSIER_AGREGATEURS = frozenset({
    SOURCE_RANSOMWARE_API, SOURCE_RANSOMWARE_TAXII, SOURCE_RANSOMLOOK, SOURCE_RANSOMFEED,
    "ThreatCluster",
})
#: Sources qui relaient une autre source sans enquete propre : elles ne comptent pas comme voix.
DOSSIER_ECHOS = frozenset({"Mastodon (infosec)"})
#: Types d'evenement. Le type evite de fusionner deux histoires qui parlent de la meme
#: entreprise pour deux raisons differentes (une fuite et une arrestation, par exemple).
DOSSIER_TYPES = (
    ("acces", re.compile(r"(access .{0,20}for sale|initial access|admin access|acces .{0,20}"
                         r"vendre|auction|enchere|ench\u00e8re|for sale)", re.I)),
    ("justice", re.compile(r"(arrest|arrested|charged|indicted|sentenced|pleads? guilty|"
                           r"arrestation|inculp|condamn)", re.I)),
    ("kit", re.compile(r"(exploit kit|malware|botnet|ddos|stealer|infostealer|campaign|"
                       r"kit de piratage)", re.I)),
    ("rancon", re.compile(r"(ransomware|ransom|rancongiciel|claimed by|revendiqu)", re.I)),
    # Le plus generique en dernier : « One in Three iPhones Exposed as d0wnp0ur Exploit Kit »
    # parle d'un kit, pas d'une fuite, meme si le titre dit « exposed ».
    ("fuite", re.compile(r"(data breach|breach|leak|leaked|exposes?|exposure|fuite|"
                         r"stolen|vol de donn)", re.I)),
)
#: Deux types qui racontent le meme incident : une fuite revendiquee par un groupe reste la
#: meme histoire qu'une fuite constatee. Un kit ou une arrestation, non.
DOSSIER_FAMILLES_TYPE = {"fuite": "exposition", "rancon": "exposition",
                         "acces": "acces", "kit": "kit", "justice": "justice"}
#: Mots capitalises qui ne designent aucune entite : sans cette liste, « Microsoft » ou
#: « Iran » fusionneraient des dizaines d'histoires sans rapport.
DOSSIER_MOTS_VIDES = frozenset("""
microsoft apple google amazon meta iran china russia france germany india japan korea israel
ukraine europe america american english french german chinese russian iranian the this that
new data breach leak cyber attack attacker attackers hackers hacker ransomware gang group
critical zero zero-day patch update warning alert report security research researchers
million billion people users records customers accounts company companies firm firms
january february march april may june july august september october november december
monday tuesday wednesday thursday friday saturday sunday today yesterday week year
cve nvd cisa cert eu us usa uk eu gdpr sec fbi nato ai llm api ios android windows linux macos
allegedly reportedly hacked hacking hacked stolen expose exposed exposes exposure leaked leaking
ecommerce e-commerce platform online unnamed unnamed source sources hackers gang underground
government ministry authorities police officials unnamed german french saudi italian
gmbh inc ltd llc corp sa ag bv kg plc pvt company group holdings
""".split())
#: Points donnes a un dossier recoupe par plusieurs redactions independantes. Meme bareme que
#: la corroboration par CVE : deux voix confortent, trois font un vrai probleme.
DOSSIER_BONUS_DEUX = _env_int("DOSSIER_BONUS_DEUX", 2, 0)
DOSSIER_BONUS_TROIS = _env_int("DOSSIER_BONUS_TROIS", 3, 0)


def _dossier_type(titre: str) -> str:
    """Type d'evenement annonce par un titre, ou "" s'il n'en annonce aucun.

    L'ordre compte : « AnyDesk admin access ... for sale » est une vente d'acces, pas une fuite,
    meme si le titre parle de donnees.
    """
    for nom, motif in DOSSIER_TYPES:
        if motif.search(titre or ""):
            return nom
    return ""


def _dossier_candidats(titre: str) -> list[tuple[str, float]]:
    """Candidats-entites d'un titre : (cle, marque de distinction).

    Une marque s'ecrit avec une majuscule, ou porte un chiffre (« d0wnp0ur »). Le premier mot
    n'est pas ecarte d'office — « Prada Data Breach … » commence par son entite — mais il est
    departage par la rarete, calculee sur tout le rapport : « Allegedly » ou « Critical »
    apparaissent des dizaines de fois, « Prada » une seule.
    """
    candidats: list[tuple[str, float]] = []
    for mot in re.finditer(r"[A-Za-z0-9][A-Za-z0-9.&'\u2019-]*", titre or ""):
        brut = mot.group(0)
        if not (brut[0].isupper() or any(c.isdigit() for c in brut)):
            continue
        cle = "".join(re.findall(r"[a-z0-9]", _hibp_ascii(brut).lower()))
        if len(cle) < 4 or cle in DOSSIER_MOTS_VIDES or cle.isdigit():
            continue
        distinction = (2.0 if any(c.isdigit() for c in cle) else 0.0) \
            + (1.0 if brut[1:] != brut[1:].lower() and brut[1:] != brut[1:].upper() else 0.0) \
            + min(len(cle), 12) / 12
        candidats.append((cle, distinction))
    return candidats


def _dossier_entite(titre: str, rarete: dict[str, int] | None = None) -> str:
    """Entite la plus distinctive du titre (« prada », « d0wnp0ur »), ou "".

    Trois criteres, dans cet ordre : la forme (un nom a chiffres comme « d0wnp0ur », puis un
    nom en CamelCase comme « AnyDesk »), la rarete sur tout le rapport (« iPhone » revient
    souvent, « Prada » une fois), enfin la longueur. La rarete seule laissait « iPhone »
    l'emporter sur « d0wnp0ur » ; la forme seule laissait « Allegedly » l'emporter sur « Prada ».
    """
    candidats = _dossier_candidats(titre)
    if not candidats:
        return ""
    def rang(candidat: tuple[str, float]) -> tuple:
        cle, _ = candidat
        chiffres = 1 if any(c.isdigit() for c in cle) else 0
        camel = 1 if re.search(r"[a-z][A-Z]", cle) or re.fullmatch(r"[A-Z]+", cle) else 0
        return (chiffres, camel, -(rarete.get(cle, 0) if rarete else 0), len(cle))
    return max(candidats, key=rang)[0]


def _dossier_famille(source: str) -> str:
    """Famille de voix d'une source : les agregateurs de fuites n'en font qu'une."""
    if source in DOSSIER_AGREGATEURS:
        return "revendications"
    return FAMILLES_SOURCES.get(source, source)


def regrouper_dossiers(groups: dict[str, list[Article]]) -> int:
    """Fusionne les articles qui racontent le meme evenement, et compte les voix reelles.

    Un article porteur de CVE garde son sort : la corroboration par CVE existe deja et compte
    les sources du meme identifiant. Ici on traite ce qu'aucune CVE ne relie : fuites,
    revendications, ventes d'acces, kits d'exploitation, arrestations.

    Retourne le nombre d'articles replies dans un dossier.
    """
    # Rarete des entites sur tout le rapport : « Allegedly » apparait partout, « Prada » une
    # fois. Sans cette mesure, le premier mot capitalise d'un titre gagnait la place.
    rarete: dict[str, int] = {}
    for articles in groups.values():
        for a in articles:
            if a.cves:
                continue
            for cle, _ in _dossier_candidats(a.title):
                rarete[cle] = rarete.get(cle, 0) + 1

    dossiers: dict[tuple[str, str], list[Article]] = {}
    for articles in groups.values():
        for a in articles:
            if a.cves:
                continue
            if a.source in DOSSIER_AGREGATEURS:
                # Chez les agregateurs, l'entite est la victime (« astino berhad »), pas le
                # groupe qui revendique : c'est elle qui doit rapprocher deux fuites.
                victime = victim_key(a.title)
                if not victime:
                    continue
                dossiers.setdefault(("victime:" + victime, "revendications"), []).append(a)
                continue
            entite = _dossier_entite(a.title, rarete)
            sorte = DOSSIER_FAMILLES_TYPE.get(_dossier_type(a.title), "")
            if not entite or not sorte:
                continue
            dossiers.setdefault((entite, sorte), []).append(a)

    replies = 0
    for (entite, sorte), membres in dossiers.items():
        if len(membres) < 2:
            # Une seule redaction : rien a confirmer, mais le dossier reste nomme pour que le
            # lecteur voie qu'il n'y a qu'une voix (et non trois agregateurs pour un fait).
            membres[0].dossier = f"{entite.replace('victime:', '')} / {sorte}"
            membres[0].voix_independantes = 0 if membres[0].source in DOSSIER_ECHOS else 1
            continue
        # Le gardien : la meilleure note parmi les voix reelles. Une echo (Mastodon) ne devient
        # jamais le representant d'un evenement qu'elle relaie.
        reels = [a for a in membres if a.source not in DOSSIER_ECHOS] or membres
        gardien = max(reels, key=lambda a: (bool(a.fuite_verifiee), a.score, a.date))
        familles = {_dossier_famille(a.source) for a in membres if a.source not in DOSSIER_ECHOS}
        gardien.dossier = f"{entite.replace('victime:', '')} / {sorte}"
        gardien.voix_independantes = len(familles)
        for a in membres:
            if a is gardien:
                continue
            if a.source != gardien.source and all(
                    s != a.source for s, _ in gardien.also_covered):
                gardien.also_covered.append((a.source, a.link))
            for src, lien in a.also_covered:      # les replis d'un repli ne sont pas perdus
                if src != gardien.source and all(s != src for s, _ in gardien.also_covered):
                    gardien.also_covered.append((src, lien))
            for articles in groups.values():
                if a in articles:
                    articles.remove(a)
                    break
            replies += 1

    # Un groupe dont tous les articles ont ete replies ailleurs ne doit pas rester : le rendu
    # lit `kv[1][0].category` pour l'ordre des rubriques, et une liste vide le faisait echouer
    # (IndexError sur list index out of range, aperçu du 2 janvier 2027).
    for nom in [n for n, arts in groups.items() if not arts]:
        del groups[nom]

    for articles in groups.values():
        for a in articles:
            if a.voix_independantes >= 3:
                a.score += DOSSIER_BONUS_TROIS
            elif a.voix_independantes == 2:
                a.score += DOSSIER_BONUS_DEUX
            if a.voix_independantes >= 2:
                a.severity = severity_badge(a.score)
        articles.sort(key=lambda x: (x.score, x.volume, x.date), reverse=True)
    if replies:
        log.info("Dossiers: %d article(s) replie(s), %d dossier(s) a 2 voix ou plus", replies,
                 sum(1 for arts in groups.values() for a in arts if a.voix_independantes >= 2))
    return replies


def apply_corroboration(groups: dict[str, list[Article]],
                        cve_sources: dict[str, set[str]]) -> int:
    """Arbitre entre l'âge d'une faille et sa couverture du jour.

    Trois sources indépendantes qui reparlent de la même CVE le même jour signalent une
    exploitation active, même si la faille date de quatre ans. Inversement, un PoC isolé pour
    une faille ancienne n'a pas l'urgence d'une KEV du jour : il plafonne à orange.

    Retourne le nombre d'articles dont le score a changé.
    """
    plafonnees = {s["name"] for s in RSS_SOURCES if s.get("age_cap")}
    modifiees = 0
    for articles in groups.values():
        for a in articles:
            # Le nombre retenu est celui de la CVE la mieux couverte. Additionner les sources
            # de deux CVE differentes fabriquait une corroboration qui n'existait sur aucune
            # d'elles : CVE 1 couverte par {A, B} et CVE 2 par {A, C} donnait trois sources.
            a.corroborated = max(
                (len(cve_sources.get(c, set())) for c in a.cves), default=0)
            a.corroborated_forts = max(
                (sum(1 for nom in cve_sources.get(c, ())
                     if SOURCE_WEIGHTS.get(nom, 0) >= POIDS_SOURCE_FORTE)
                 for c in a.cves), default=0)
            # Mesure fantôme : les registres d'exploitation (CISA, VulnCheck, EUVD) ne sont
            # pas des preuves indépendantes du même fait ; le compteur réel reste inchangé.
            a.corroboration_independante = max(
                (len({FAMILLES_SOURCES.get(nom, nom) for nom in cve_sources.get(c, ())
                      if nom not in REGISTRES_EXPLOITATION
                      and SOURCE_WEIGHTS.get(nom, 0) >= POIDS_SOURCE_FORTE})
                 for c in a.cves), default=0)
            avant = a.score
            if a.corroborated_forts >= CORROBORATION_MIN:
                a.score += CORROBORATION_BONUS
            elif a.corroborated_forts >= 2:
                a.score += CORROBORATION_BONUS_DEUX
            elif a.source in plafonnees:
                annee = _oldest_cve_year(a.cves)
                if annee and datetime.now(timezone.utc).year - annee >= 2:
                    a.score = min(a.score, CRITICAL_THRESHOLD - 1)
            if a.score != avant:
                a.severity = severity_badge(a.score)
                modifiees += 1
    for items in groups.values():
        items.sort(key=lambda a: (a.score, a.volume, a.date), reverse=True)
    return modifiees


def _url_vulnrichment(cve: str) -> str | None:
    """Adresse du fichier CISA Vulnrichment d'une CVE.

    L'arborescence du dépôt range les CVE par année puis par millier (« 2026/26xxx/ »), si
    bien que l'adresse se déduit de l'identifiant : aucun index à interroger.
    """
    morceaux = cve.strip().upper().split("-")
    if (len(morceaux) != 3 or morceaux[0] != "CVE"
            or not morceaux[1].isdigit() or not morceaux[2].isdigit()):
        return None
    annee, numero = morceaux[1], morceaux[2]
    dossier = (numero[:-3] or "0") + "xxx"
    return (f"https://raw.githubusercontent.com/cisagov/vulnrichment/develop/"
            f"{annee}/{dossier}/CVE-{annee}-{numero}.json")


def _ssvc_du_document(donnees) -> dict[str, str] | None:
    """Options SSVC d'un enregistrement CVE 5.x, ou None si le CISA ne s'est pas prononcé."""
    conteneurs = donnees.get("containers") if isinstance(donnees, dict) else None
    for conteneur in (conteneurs or {}).get("adp") or []:
        if not isinstance(conteneur, dict):
            continue
        if "Vulnrichment" not in str(conteneur.get("title") or ""):
            continue
        for metrique in conteneur.get("metrics") or []:
            autre = (metrique or {}).get("other") or {}
            if str(autre.get("type")) != "ssvc":
                continue
            options: dict[str, str] = {}
            for option in (autre.get("content") or {}).get("options") or []:
                if isinstance(option, dict):
                    options.update({str(k): str(v) for k, v in option.items()})
            if options:
                return options
    return None


def _lire_cache_ssvc() -> dict[str, dict]:
    """Entrées normalisées, ancien format plat compris.

    Le format versionné porte pour chaque CVE sa décision, sa date d'observation, son
    expiration et le statut HTTP. Un ancien cache ne porte que les options : il reste
    utilisable pour le score mais sera revérifié, faute de date de fraîcheur.
    """
    try:
        data = json.loads(Path(SSVC_CACHE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    if isinstance(data.get("cves"), dict):
        source = data["cves"]
    else:
        source = data
    entrees: dict[str, dict] = {}
    for cle, entree in source.items():
        if not isinstance(entree, dict):
            continue
        if "decision" in entree:
            decision = entree.get("decision")
            if not isinstance(decision, dict):
                continue
            entrees[str(cle)] = {
                "decision": {str(k): str(v) for k, v in decision.items()},
                "observed_at": entree.get("observed_at"),
                "expires_at": entree.get("expires_at"),
                "http_status": entree.get("http_status"),
            }
        else:
            entrees[str(cle)] = {
                "decision": {str(k): str(v) for k, v in entree.items()},
                "observed_at": None,
                "expires_at": None,
                "http_status": None,
            }
    return entrees


def _ssvc_cache_fraiche(entree: dict, maintenant: datetime) -> bool:
    expiration = _date_iso(entree.get("expires_at"))
    if expiration is None:
        return False
    if expiration.tzinfo is None:
        expiration = expiration.replace(tzinfo=timezone.utc)
    if maintenant.tzinfo is None:
        maintenant = maintenant.replace(tzinfo=timezone.utc)
    return maintenant < expiration


def _entree_cache_ssvc(decision: dict[str, str], statut: int,
                       maintenant: datetime) -> dict:
    quand = maintenant.astimezone(timezone.utc)
    return {
        "decision": dict(decision),
        "observed_at": quand.isoformat(),
        "expires_at": (quand + timedelta(days=SSVC_CACHE_TTL_DAYS)).isoformat(),
        "http_status": statut,
    }


def _ssvc_gravite(options: dict[str, str]) -> tuple[int, int, int]:
    exploitation = str(options.get("Exploitation") or "").lower()
    rang = {"active": 2, "poc": 1}.get(exploitation, 0)
    return (
        rang,
        int(str(options.get("Automatable") or "").lower() == "yes"),
        int(str(options.get("Technical Impact") or "").lower() == "total"),
    )


def _ssvc_bonus(options: dict[str, str]) -> tuple[int, list[str]]:
    bonus = 0
    badges: list[str] = []
    exploitation = str(options.get("Exploitation") or "").lower()
    if exploitation == "active":
        bonus += 5
        badges.append("⚔️ SSVC:active")
    elif exploitation == "poc":
        bonus += 2
        badges.append("🧪 SSVC:poc")
    if str(options.get("Automatable") or "").lower() == "yes":
        bonus += 1
        badges.append("🤖 SSVC:automatable")
    if str(options.get("Technical Impact") or "").lower() == "total":
        bonus += 1
    return bonus, badges


def enrichir_ssvc(session: requests.Session, groups: dict[str, list[Article]],
                  maximum: int = SSVC_MAX_CVE, *,
                  maintenant: datetime | None = None) -> int:
    """Applique les décisions SSVC du CISA aux articles qui portent une CVE.

    Le moteur devine l'exploitation par les mots (« exploitation active », « dans la nature ») :
    une formulation inhabituelle lui échappe. Le SSVC est une décision du CISA — Exploitation
    (none/poc/active), Automatable, Technical Impact — lue dans CISA Vulnrichment (CC0).

    Chaque CVE coûte une requête d'environ 5 Ko : on ne traite que les articles de tête, et le
    résultat est mis en cache avec une durée de vie d'une semaine. Un échec reste muet, c'est
    un enrichissement, pas une source. Pour un article multi-CVE, on retient la décision la
    plus grave, comme EPSS et CVSS prennent déjà leur maximum sur les CVE de l'article.
    """
    articles = [a for items in groups.values() for a in items if a.cves]
    if not articles:
        return 0
    articles.sort(key=lambda a: a.score, reverse=True)

    maintenant = maintenant or datetime.now(timezone.utc)
    if maintenant.tzinfo is None:
        maintenant = maintenant.replace(tzinfo=timezone.utc)
    cache = _lire_cache_ssvc()
    demandees: list[str] = []
    for article in articles:
        for cve in article.cves:
            connue = cve in cache and _ssvc_cache_fraiche(cache[cve], maintenant)
            if not connue and cve not in demandees:
                demandees.append(cve)
                if len(demandees) >= maximum:
                    break
        if len(demandees) >= maximum:
            break

    nouvelles = 0
    ajouts = 0
    for index, cve in enumerate(demandees):
        if _budget_epuise():
            log.warning("SSVC: budget epuise, %d CVE non interrogees", len(demandees) - index)
            break
        url = _url_vulnrichment(cve)
        if not url:
            continue
        try:
            reponse = session.get(url, timeout=TIMEOUT, stream=True)
            if reponse.status_code == 404:
                reponse.close()
                # Le CISA ne s'est pas prononcé : on le retient, mais seulement une semaine.
                cache[cve] = _entree_cache_ssvc({}, 404, maintenant)
                ajouts += 1
                continue
            _verifier(reponse)
            options = _ssvc_du_document(_json_borne(reponse))
        except (requests.RequestException, ValueError, AttributeError) as exc:
            log.debug("SSVC %s : %s", cve, exc)
            continue
        if options:
            nouvelles += 1
        # Une réponse 200 valide sans bloc SSVC remplace aussi une ancienne décision
        # expirée : sinon elle continuerait à scorer et serait redemandée à chaque passage.
        cache[cve] = _entree_cache_ssvc(options or {}, 200, maintenant)
        ajouts += 1
    if ajouts:
        _write_json_atomic(SSVC_CACHE_FILE, {
            "version": SSVC_CACHE_VERSION,
            "cves": cache,
        })

    modifiees = 0
    for article in articles:
        options = None
        for cve in article.cves:
            entree = cache.get(cve)
            decision = entree.get("decision") if isinstance(entree, dict) else None
            if not isinstance(decision, dict) or not decision:
                continue
            if options is None or _ssvc_gravite(decision) > _ssvc_gravite(options):
                options = decision
        if not options:
            continue
        article.ssvc = dict(options)
        bonus, badges = _ssvc_bonus(options)
        if not bonus:
            continue
        article.score += bonus
        article.severity = severity_badge(article.score)
        if badges:
            article.tags = f"{' '.join(badges)} {article.tags}".strip()
        modifiees += 1
    if modifiees:
        log.info("SSVC : %d article(s) enrichi(s), %d CVE lues", modifiees, nouvelles)
    return modifiees


def evaluer_score_fantome(article: Article) -> tuple[int, dict[str, int]]:
    """Calcule une seconde notation additive sans jamais toucher au score réel.

    Les preuves de même famille ne s'additionnent pas : une exploitation confirmée par le
    texte, le KEV, SSVC et un module public ne vaut qu'un seul niveau (6, ou 2 pour un
    simple PoC). EPSS, zéro-day, rançon, impact, gravité et contexte restent des catégories
    distinctes. Les registres d'exploitation ne sont pas comptés comme sources indépendantes
    dans la corroboration. Aucun plafond KEV ni plafond d'âge n'est appliqué ici : ce score
    est une mesure, pas un nouveau seuil.
    """
    signaux = article.signaux_texte if isinstance(article.signaux_texte, dict) else {}
    detail: dict[str, int] = {}
    for categorie, points in signaux.items():
        if (categorie in CATEGORIES_SCORE_FANTOME and categorie not in {
                "exploitation", "epss", "gravite", "contexte",
                "fiabilite_source", "corroboration"}
                and isinstance(points, int) and not isinstance(points, bool) and points > 0):
            detail[categorie] = points
    ssvc = article.ssvc if isinstance(article.ssvc, dict) else {}
    exploitation = str(ssvc.get("Exploitation") or "").lower()
    confirmee = (article.exploitation_externe == "confirmee"
                 or exploitation == "active" or signaux.get("exploitation", 0) >= 6
                 or article.circl_exploitation_confirmee)
    poc = (article.exploitation_externe == "poc" or exploitation == "poc"
           or article.circl_poc)
    if confirmee:
        detail["exploitation"] = 6
    elif poc:
        detail["exploitation"] = 2
    rancon = 5 if article.rancon_confirmee else max(0, detail.get("rancon", 0))
    if rancon:
        detail["rancon"] = rancon
    if "⚡" in (article.tags or ""):
        detail["campagne"] = max(3, detail.get("campagne", 0))
    impact = detail.get("impact", 0)
    if str(ssvc.get("Technical Impact") or "").lower() == "total":
        impact = max(impact, 1)
    if impact:
        detail["impact"] = impact
    epss = 4 if (article.epss is not None and article.epss >= 0.5) else (
        2 if (article.epss is not None and article.epss >= 0.1) else 0)
    if epss:
        detail["epss"] = epss
    gravite = 0
    if isinstance(article.cvss, (int, float)) and not isinstance(article.cvss, bool):
        gravite = 2 if article.cvss >= 9.0 else (1 if article.cvss >= 7.0 else 0)
    gravite = max(gravite, article.gravite_externe or 0)
    if gravite:
        detail["gravite"] = gravite
    contexte = max(0, article.contexte_score or 0)
    if str(ssvc.get("Automatable") or "").lower() == "yes":
        contexte += 1
    if contexte:
        detail["contexte"] = contexte
    fiabilite = (0 if article.source in REGISTRES_EXPLOITATION
                 else SOURCE_WEIGHTS.get(article.source, 0))
    if fiabilite:
        detail["fiabilite_source"] = fiabilite
    if article.corroboration_independante >= CORROBORATION_MIN:
        detail["corroboration"] = CORROBORATION_BONUS
    elif article.corroboration_independante >= 2:
        detail["corroboration"] = CORROBORATION_BONUS_DEUX
    propre = {cle: detail[cle] for cle in CATEGORIES_SCORE_FANTOME if detail.get(cle, 0) > 0}
    return sum(propre.values()), propre


def appliquer_score_fantome(groups: dict[str, list[Article]]) -> int:
    """Renseigne score_fantome et son détail ; ne modifie jamais score, severity ou tags."""
    modifies = 0
    for articles in groups.values():
        for article in articles:
            score, detail = evaluer_score_fantome(article)
            if article.score_fantome != score or article.detail_score_fantome != detail:
                modifies += 1
            article.score_fantome = score
            article.detail_score_fantome = detail
    return modifies


def build_subject(now: datetime, totals: dict) -> str:
    """Sujet du rapport : identité, date, puis les chiffres qui disent s'il faut ouvrir.

    La date garde le format jour/mois/année : c'est le choix du propriétaire du dépôt, et
    il est centralisé ici pour qu'un seul endroit gouverne le jour où il change d'avis.
    """
    sujet = f"🛡️ Cyber security watch — {now:%d/%m/%Y}"
    if totals.get("critical"):
        sujet += f" · 🔴 {totals['critical']} critical"
    if totals.get("campaigns"):
        sujet += f" · ⚡ {totals['campaigns']} campaign(s)"
    return sujet


def degradation_reason(errors: list[str], total_sources: int | None = None) -> str | None:
    """Pourquoi la veille est dégradée, ou None si elle est saine.

    Sert deux fois, et c'est le point : avant l'envoi, pour ne pas expédier un rapport vide,
    et après, pour que le run apparaisse en rouge. Les deux jugent sur les mêmes critères.
    `total_sources` vaut le total du rapport quotidien par défaut ; le mode alerte passe le
    sien (les flux d'alerte et les collecteurs), qui n'est pas le même.
    """
    if total_sources is None:
        total_sources = _sources_tentees_prevues()
    if any("budget de collecte epuise" in str(err).lower()
           or "budgetcollecteepulse" in str(err).lower() for err in errors):
        return "budget de collecte epuise: degraded watch"
    if total_sources - len(errors) <= 0:
        return "No reachable source"
    if len(errors) > total_sources * 0.3:
        return f"{len(errors)}/{total_sources} sources in error: degraded watch"
    if any(err.startswith("CISA KEV") for err in errors):
        return "CISA KEV unavailable: degraded watch"
    return None


def _collecteur_configure(nom: str) -> bool:
    if nom == SOURCE_VULNCHECK:
        return bool(_secret("VULNCHECK_API_KEY").strip())
    if nom == SOURCE_MALWAREBAZAAR:
        return bool(_secret("ABUSECH_AUTH_KEY").strip())
    if nom == SOURCE_OTX:
        return bool(_secret("OTX_API_KEY").strip())
    if nom == SOURCE_VULDB:
        return bool(VULDB_RSS_ENABLED)
    if nom == SOURCE_RANSOMWARE_TAXII:
        return bool(RANSOMWARE_API_KEY)
    return True


def _sources_tentees_prevues() -> int:
    """Sources que ce processus tentera avec la configuration chargée, sans réseau."""
    flux = sum(1 for source in RSS_SOURCES if not source.get("disabled"))
    api = sum(1 for nom in EXTRA_SOURCE_NAMES if _collecteur_configure(nom))
    return flux + api


def _initialiser_outcomes() -> None:
    """Vide les diagnostics du run et inscrit d'emblée les sources non tentées."""
    SOURCE_OUTCOMES.clear()
    SOURCES_TENTEES.clear()
    CACHE_FALLBACKS.clear()
    for source in RSS_SOURCES:
        if source.get("disabled"):
            SOURCE_OUTCOMES[source["name"]] = SourceOutcome(source["name"], "desactivee")
    for nom in EXTRA_SOURCE_NAMES:
        if not _collecteur_configure(nom):
            SOURCE_OUTCOMES[nom] = SourceOutcome(nom, "non_configuree")


def _age_cache_lisible(age_s: int | None) -> str:
    if age_s is None:
        return "unknown"
    if age_s < 60:
        return f"{age_s} s"
    if age_s < 3600:
        return f"{age_s // 60} min"
    if age_s < 86400:
        return f"{age_s // 3600} h"
    return f"{age_s // 86400} d"


def _notes_cache() -> list[str]:
    """Les replis sur cache du run courant, prêts pour le bandeau du rapport."""
    return [
        f"{nom}: live fetch failed; local cache used "
        f"(age {_age_cache_lisible(age_s)})"
        for nom, age_s in CACHE_FALLBACKS.items()
    ]


def _resume_sante_sources(outcomes: list[SourceOutcome]) -> str:
    """Résumé lisible des états par source : tentées, panne, cache, non-tentatives."""
    comptes = Counter(o.etat for o in outcomes)
    tentees = sum(1 for o in outcomes if o.tentatives)
    morceaux = [f"{tentees} attempted", f"{comptes.get('ok', 0)} ok"]
    if comptes.get("erreur"):
        morceaux.append(f"{comptes['erreur']} error(s)")
    if comptes.get("cache_perime"):
        morceaux.append(f"{comptes['cache_perime']} cache fallback")
    non_configurees = sorted(o.nom for o in outcomes if o.etat == "non_configuree")
    if non_configurees:
        morceaux.append(f"{len(non_configurees)} not configured ({', '.join(non_configurees)})")
    desactivees = sorted(o.nom for o in outcomes if o.etat == "desactivee")
    if desactivees:
        morceaux.append(f"{len(desactivees)} disabled ({', '.join(desactivees)})")
    return " · ".join(morceaux)


def _evenement_debut(mode: str) -> None:
    """Ouvre l'événement final du run ; remplacé par le dernier état à la sortie."""
    global _DEBUT_RUN
    _DEBUT_RUN = time.monotonic()
    _EVENEMENT_RUN.clear()
    _EVENEMENT_RUN.update({
        "schema": RUN_EVENT_SCHEMA,
        "version": RUN_EVENT_VERSION,
        "mode": mode,
        "status": "refused",
        "reason": "not_finished",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "edition_id": os.environ.get("EDITION_ID") or None,
    })
    ETAT_DB.update(open=False, schema_version=None)
    DELIVERY_RESULTS.clear()
    _http_metriques_reinitialiser()


def _etat_run(etat: str, raison: str | None = None) -> None:
    _EVENEMENT_RUN["status"] = etat
    _EVENEMENT_RUN["reason"] = raison


def _ajouter_livraison(canal: str, objet: str, etat: str) -> None:
    """Trace un résultat de livraison sans URL, adresse ni corps."""
    DELIVERY_RESULTS.append({"canal": str(canal), "objet": str(objet), "etat": str(etat)})


def _evenement_finaliser(code: int) -> None:
    """Écrit l'événement final atomiquement, si le lanceur a fourni un chemin."""
    fin = datetime.now(timezone.utc)
    compteurs = {"attempted": 0, "ok": 0, "error": 0, "cache": 0,
                 "not_configured": 0, "disabled": 0}
    for outcome in SOURCE_OUTCOMES.values():
        if outcome.tentatives:
            compteurs["attempted"] += 1
        if outcome.etat == "ok":
            compteurs["ok"] += 1
        elif outcome.etat == "erreur":
            compteurs["error"] += 1
        elif outcome.etat == "cache_perime":
            compteurs["cache"] += 1
        elif outcome.etat == "non_configuree":
            compteurs["not_configured"] += 1
        elif outcome.etat == "desactivee":
            compteurs["disabled"] += 1
    _EVENEMENT_RUN.update({
        "finished_at": fin.isoformat(),
        "duration_ms": max(0, int((time.monotonic() - _DEBUT_RUN) * 1000)),
        "exit_code": int(code),
        "sources": compteurs,
        "db": dict(ETAT_DB),
        "deliveries": list(DELIVERY_RESULTS),
    })
    chemin = RUN_EVENT_FILE.strip()
    if chemin:
        _write_json_atomic(Path(chemin), _EVENEMENT_RUN)
    with contextlib.suppress(OSError):
        _enregistrer_metriques_http()


@contextlib.contextmanager
def _preview_state():
    """Travaille sur une copie jetable de l'état : un aperçu ne consomme rien.

    Les fichiers d'état sont relatifs au répertoire courant : on copie ceux qui existent,
    on se place dans le dossier temporaire, puis on revient. seen.json, stats.db et les
    caches ne sont donc jamais touchés — sinon l'aperçu du matin amputerait le rapport du
    lendemain en marquant les liens comme déjà vus.
    """
    ancien = os.getcwd()
    with tempfile.TemporaryDirectory(prefix="veille-apercu-") as tmp:
        # CVE List comprise : sans sa memoire de tete, l'apercu repart en amorcage a chaque
        # fois et ne montre jamais la rubrique, alors que le rapport du matin la contient.
        for nom in (SEEN_FILE, DB_FILE, KEV_CACHE_FILE, METASPLOIT_CACHE_FILE,
                    SSVC_CACHE_FILE, ALERT_FILE, VULDB_STATE_FILE, CVE_LIST_STATE_FILE,
                    HIBP_CACHE_FILE):
            source = Path(nom)
            if source.exists():
                shutil.copy2(source, Path(tmp) / source.name)
        try:
            os.chdir(tmp)
            yield
        finally:
            os.chdir(ancien)


class EtatVerrouille(RuntimeError):
    """Un autre moteur tient deja le verrou d'etat."""


class VerrouIndisponible(EtatVerrouille):
    """Le verrou d'etat n'a pas pu etre prepare : le passage est refuse."""


@contextlib.contextmanager
def verrou_etat(nom: str = ".moteur.verrou"):
    """Exclusion mono-instance autour de la lecture-fusion-ecriture des etats.

    L'application a son propre verrou, mais le mode cache `--moteur` et un lancement direct ne
    passent pas par lui : deux collectes pouvaient partir du meme `seen.json` perime et se
    remplacer. Ce verrou couvre le run entier, pas seulement `os.replace`.
    """
    fichier = None
    try:
        fichier = open(nom, "a+b", opener=lambda chemin, drapeaux: os.open(
            chemin, drapeaux | getattr(os, "O_NOFOLLOW", 0), 0o600))
        # Windows refuse de verrouiller un octet qui n'existe pas : le verrou a besoin d'un
        # fichier non vide, meme d'un seul octet.
        fichier.seek(0, os.SEEK_END)
        if fichier.tell() == 0:
            fichier.write(b"\0")
            fichier.flush()
    except OSError as exc:
        # `open` a pu reussir et `seek`/`write` echouer : le descripteur doit etre ferme ici,
        # sinon il reste ouvert jusqu'au ramassage (CodeQL py/file-not-closed).
        if fichier is not None:
            with contextlib.suppress(OSError):
                fichier.close()
        raise VerrouIndisponible(f"Verrou d'etat indisponible : {exc}") from exc
    try:
        if os.name == "nt":
            import msvcrt

            try:
                fichier.seek(0)
                msvcrt.locking(fichier.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                raise EtatVerrouille(str(exc)) from exc
        else:
            import fcntl

            try:
                fcntl.flock(fichier.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise EtatVerrouille(str(exc)) from exc
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                if os.name == "nt":
                    import msvcrt

                    fichier.seek(0)
                    msvcrt.locking(fichier.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fichier.fileno(), fcntl.LOCK_UN)
    finally:
        fichier.close()


#: Les dix-sept collecteurs d'API, dans l'ordre du rapport. Une seule liste pour les deux chemins :
#: `main()` et `main_alert()` portaient chacun les memes onze blocs `try/except` copies, et
#: oublier un bloc dans l'un des deux transformait une panne de collecteur en arret du run
#: (audit du 12 decembre, S-17). Les lambdas absorbent les signatures reelles : certains
#: collecteurs ne prennent pas `since`, d'autres pas `seen`.
def _appel_collect_ransomware_taxii(session, since, seen):
    """Adaptateur nomme : CodeQL refuse le lambda inutile, les tests remplacent l'attribut."""
    return collect_ransomware_taxii(session, since, seen)


def _appel_collect_ransomlook(session, since, seen):
    return collect_ransomlook(session, since, seen)


def _appel_collect_ransomfeed(session, since, seen):
    return collect_ransomfeed(session, since, seen)


def _appel_collect_malwarebazaar(session, since, seen):
    return collect_malwarebazaar(session, since, seen)


def _appel_collect_ips(session, since, seen):
    return collect_fortiguard_ips(session, since, seen)


def _appel_collect_otx_pulses(session, since, seen):
    return collect_otx_pulses(session, since, seen)


def _appel_collect_vuldb_critical(session, since, seen):
    return collect_vuldb_critical(session, since, seen)


COLLECTEURS = (
    (SOURCE_KEV, lambda session, since, seen: collect_cisa_kev(session, seen)),
    # Avant GitHub Advisory : a lien identique, `group_articles` garde le premier arrive.
    # L'avis Patchstack devient donc le representant, et sa copie GHSA le confirme.
    (SOURCE_PATCHSTACK, lambda session, since, seen: collect_patchstack_cna(session, since)),
    (SOURCE_GITHUB, lambda session, since, seen: collect_github_advisories(session, since)),
    (SOURCE_RANSOMWARE_API,
     lambda session, since, seen: collect_ransomware_victims(session, since)),
    (SOURCE_RANSOMWARE_TAXII, _appel_collect_ransomware_taxii),
    (SOURCE_RANSOMLOOK, _appel_collect_ransomlook),
    (SOURCE_RANSOMFEED, _appel_collect_ransomfeed),
    (SOURCE_MALWAREBAZAAR, _appel_collect_malwarebazaar),
    (SOURCE_OTX, _appel_collect_otx_pulses),
    (SOURCE_VULDB, _appel_collect_vuldb_critical),
    (SOURCE_HIBP, lambda session, since, seen: collect_hibp(session, since)),
    (SOURCE_EUVD, lambda session, since, seen: collect_euvd(session, since)),
    (SOURCE_VULNCHECK, lambda session, since, seen: collect_vulncheck_kev(session, since)),
    (SOURCE_REDHAT, lambda session, since, seen: collect_redhat(session, since)),
    (SOURCE_SIEMENS, lambda session, since, seen: collect_siemens(session, since)),
    (SOURCE_EDGAR, lambda session, since, seen: collect_edgar_item_105(session, since)),
    (SOURCE_NVD, lambda session, since, seen: collect_nvd_vendors(session, since)),
    (SOURCE_IPS, _appel_collect_ips),
    (SOURCE_METASPLOIT, lambda session, since, seen: collect_metasploit_cves(session)),
    (SOURCE_GCP, lambda session, since, seen: collect_gcp(session, since)),
    # En dernier : son lien (cve.org) differe de celui des autres sources, mais un article
    # dont toutes les CVE sont deja connues se replie sur les precedents.
    (SOURCE_CVE_LIST, lambda session, since, seen: collect_cve_list(session, since)),
)


def collecter_apis(session: requests.Session, since: datetime,
                    seen: set[str]) -> list[tuple[list[Article], str | None]]:
    """Resultats des dix-sept collecteurs : une panne n'arrete jamais le run.

    Frontiere de fiabilite unique : chaque collecteur est appele sous le meme `except`, et le
    nom qui part au journal et dans le bandeau est celui de la table.
    """
    # Chaque passage repart de pages fraiches : le cache ne sert qu'a eviter le doublon
    # entre deux sources qui lisent les memes pages (GitHub Advisory et la CNA Patchstack).
    _GHSA_MEMO.clear()
    resultats: list[tuple[list[Article], str | None]] = []
    a_tenter: list[tuple[str, object]] = []
    for nom, fonction in COLLECTEURS:
        # Ces cinq collecteurs ne font aucune requête sans clé ou option. Ils ne sont alors ni tentés
        # ni comptés comme en panne dans le dénominateur du bandeau.
        if not _collecteur_configure(nom):
            SOURCE_OUTCOMES.setdefault(nom, SourceOutcome(nom, "non_configuree"))
            continue
        a_tenter.append((nom, fonction))
    if a_tenter:
        # Pool borne : les collecteurs API ne dependent pas les uns des autres, et une session
        # requests ne se partage pas entre threads (`thread_session()` en donne une par fil).
        # `pool.map` garde l'ordre de COLLECTEURS, dont depend le representant de `group_articles`.
        def tache(element: tuple[str, object]) -> tuple[list[Article], str | None]:
            nom, fonction = element
            return _tenter_source(nom, lambda: fonction(thread_session(), since, seen))

        with ThreadPoolExecutor(max_workers=min(4, len(a_tenter))) as pool:
            resultats.extend(pool.map(tache, a_tenter))
    return resultats


def _rapport_email_trop_lourd(html_size: int, text_size: int, *,
                              plafond: int | None = None) -> bool:
    """Vrai si le rapport dépasse le plafond d'octets actif ; zéro le désactive."""
    budget = MAX_EMAIL_BYTES if plafond is None else plafond
    return budget > 0 and html_size + text_size > budget


def _rendre_rapport_borne(groups: dict[str, list[Article]], errors,
                          stats=None, reminders=None, vendors=None, *,
                          max_articles: int | None = None, silent=None,
                          fresh=None, source_states=None, moved_states=None,
                          sources_attempted=None, cache_notices=None,
                          source_outcomes=None,
                          plafond: int | None = None
                          ) -> tuple[str, str, int, int, int]:
    """Rend les deux corps du rapport en réduisant le nombre d'articles sous le plafond.

    Le plafond porte sur la somme des octets UTF-8 des corps HTML et texte, avant
    l'encodage MIME. Il s'arrête au plancher de 40 articles ; si le rapport reste plus
    gros, l'appelant refuse l'envoi (voir `_main_sous_verrou`).
    """
    limite = MAX_EMAIL_ARTICLES if max_articles is None else max_articles
    budget = MAX_EMAIL_BYTES if plafond is None else plafond
    options = {"silent": silent, "fresh": fresh, "source_states": source_states,
               "moved_states": moved_states,
               "sources_attempted": sources_attempted,
               "cache_notices": cache_notices,
               "source_outcomes": source_outcomes}

    def rendre(nombre: int) -> tuple[str, str, int, int]:
        html_report = render_html(groups, errors, stats, reminders, vendors,
                                  max_articles=nombre, **options)
        text_report = render_text(groups, errors, stats, reminders, vendors,
                                  max_articles=nombre, **options)
        return (html_report, text_report, len(html_report.encode("utf-8")),
                len(text_report.encode("utf-8")))

    html_report, text_report, html_size, text_size = rendre(limite)
    # Réduire par paliers de 10 % évite qu'un jour chargé fasse chuter le rapport à 40 articles.
    while budget > 0 and html_size + text_size > budget and limite > 40:
        limite = max(40, limite - max(1, limite // 10))
        log.warning("Report of %d KB: reducing to %d items",
                    (html_size + text_size) // 1000, limite)
        html_report, text_report, html_size, text_size = rendre(limite)
    log.info("Report size: %.1f KB HTML + %.1f KB text (%d items max)",
             html_size / 1024, text_size / 1024, limite)
    if budget > 0 and html_size + text_size > budget:
        log.warning("Report of %d KB: Gmail truncation risk",
                    (html_size + text_size) // 1000)
    return html_report, text_report, limite, html_size, text_size


def archiver_rapport(jour: str, html_report: str, text_report: str,
                     partage: dict | None = None) -> list[Path]:
    """Écrit le rapport envoyé dans l'archive du jour, puis purge les vieux fichiers.

    Trois fichiers, un contrat : `archive/AAAA-MM-JJ.html` (le corps HTML de la page),
    `.txt` (le digest que le titre et les compteurs viennent de lire) et
    `.partage.json` (la sélection et les textes calculés par le moteur). Le dépôt
    SecDailyBrief-social les lit tels quels pour rendre la page publique du jour, sans
    rien recalculer — donc la page dit exactement ce que le courriel disait.

    Rien ici n'est indispensable au passage : un disque plein ou un dossier en lecture
    seule doit laisser le rapport partir quand même, d'où l'appel sous `try` par l'appelant.
    """
    dossier = Path(ARCHIVE_DIR)
    dossier.mkdir(parents=True, exist_ok=True)
    ecrits = []
    for extension, contenu in ((".html", html_report), (".txt", text_report)):
        chemin = dossier / f"{jour}{extension}"
        _write_text_atomic(chemin, contenu)
        ecrits.append(chemin)
    if partage is not None:
        chemin = dossier / f"{jour}.partage.json"
        _write_json_atomic(chemin, partage)
        ecrits.append(chemin)
    # Purge : seuls les noms qui sont de vraies dates sont candidats, et l'âge se compte en
    # jours de calendrier — un fichier d'un autre nom n'est jamais touché.
    limite = datetime.now(timezone.utc).date() - timedelta(days=ARCHIVE_JOURS)
    for chemin in dossier.iterdir():
        if not chemin.is_file():
            continue
        try:
            quand = datetime.strptime(chemin.name[:10], "%Y-%m-%d").date()
        except ValueError:
            continue
        if quand < limite:
            try:
                chemin.unlink()
            except OSError as exc:
                log.warning("Purge archive impossible pour %s: %s", chemin, exc)
    return ecrits


def main() -> int:
    _evenement_debut("preview" if PREVIEW else "daily")
    code = 1
    try:
        with verrou_etat():
            code = _main_sous_verrou()
    except VerrouIndisponible as exc:
        log.error("%s : ce passage ne fait rien", exc)
        _etat_run("refused", "lock_unavailable")
    except EtatVerrouille:
        log.warning("Un autre moteur tient l'etat : ce passage ne fait rien")
        code = 0
        _etat_run("noop", "already_running")
    except Exception as exc:  # noqa: BLE001 - l'événement doit exister même si le run casse
        _etat_run("refused", f"unexpected:{type(exc).__name__}")
        raise
    finally:
        _evenement_finaliser(code)
    return code


def _main_sous_verrou() -> int:
    _initialiser_outcomes()
    charger_perimetre()
    config = None if PREVIEW else validate_config()  # l'aperçu n'envoie rien : pas de SMTP requis
    now = datetime.now(TZ)
    today = now.date().isoformat()
    previous = load_seen_links()
    seen = set(previous)
    since = datetime.now(timezone.utc) - timedelta(hours=WINDOW_HOURS)
    session = create_session()
    demarrer_budget()
    conn = open_db()

    # Garde de redondance : si le rapport du jour est déjà parti (créneaux précédents), on s'arrête
    # ici, avant toute collecte. FORCE_VEILLE=1 permet de passer outre (test ou envoi manuel voulu).
    # Deux mémoires du même fait : la base et le marqueur. Le rapport est déjà parti si l'une des
    # deux dit le jour — lire la seule base quand elle répond rouvrait la garde d'une base en
    # lecture seule qui portait la date d'hier, et celle d'un marqueur écrit un jour sans base dès
    # que la base revenait avec un historique.
    deja_parti = (meta_get(conn, META_DERNIERE_VEILLE) == today
                  or marqueur_lu() == today)
    if not FORCE_VEILLE and deja_parti:
        log.info("Daily report already sent on %s: nothing to do.", today)
        if conn is not None:
            conn.close()  # sortie anticipée : la connexion ne passe pas par le finally
        _etat_run("noop", "already_sent")
        return 0

    try:
        results = collecter_apis(session, since, seen)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results += list(pool.map(
                lambda s: collect_source(s, since, seen),
                [s for s in RSS_SOURCES if not s.get("disabled")]))
        orca_articles, orca_etat, orca_erreur = collecter_orca(session)
        if orca_erreur:
            errors_orca = [orca_erreur]
        else:
            errors_orca = []

        results = dedupe_ransomware(results)
        errors = [err for _, err in results if err]
        errors += errors_orca
        groups, new_links = group_articles(results)
        # Couverture croisée calculée sur les résultats bruts : un article replié par la
        # déduplication compte quand même comme une source ayant parlé de la CVE.
        cve_sources: dict[str, set[str]] = {}
        for articles_bruts, _ in results:
            for a_brut in articles_bruts:
                for c_brut in a_brut.cves:
                    cve_sources.setdefault(c_brut, set()).add(a_brut.source)
        # Télémétrie des pots de miel : enrichit le détail des CVE déjà présentes, sans ligne de plus.
        enrich_with_mirage(groups, fetch_mirage_stats(session))
        enrich_with_circl(groups, fetch_circl_sightings(session))
        _enrichir_cvelistv5_si_actif(session, groups, cve_sources)
        # Le rapport glissant repete un article deux jours : ce marqueur distingue les nouveautes.
        deja_vus = set(previous)
        fresh = {lien for lien in new_links if lien not in deja_vus}
        sync_kev(conn, KEV_VULNS)

        # Enrichissements optionnels : une panne ne doit jamais empêcher l'envoi du rapport
        infos: dict[str, dict] = {}
        try:
            infos = enrich(session, groups, load_cvss_cache(conn), load_products(conn))
        except Exception as exc:  # noqa: BLE001
            log.warning("EPSS/CVSS enrichment skipped: %s", exc)
        apply_corroboration(groups, cve_sources)
        # Verification des fuites annoncees contre le registre Have I Been Pwned : une
        # annonce non verifiee reste une annonce, une fuite averee porte son compte exact.
        try:
            verifier_fuites_hibp(session, groups)
        except Exception as exc:  # noqa: BLE001 - une verification ratee n'empeche pas le rapport
            log.warning("%s: verification impossible (%s)", SOURCE_HIBP, type(exc).__name__)
        # Plusieurs redactions, un seul evenement : une ligne et un compteur de voix, au lieu
        # de cinq lignes qui se repondent sans se confirmer.
        try:
            regrouper_dossiers(groups)
        except Exception as exc:  # noqa: BLE001 - un regroupement rate ne perd aucun article
            log.warning("Dossiers: regroupement impossible (%s)", type(exc).__name__)
        try:
            enrichir_ssvc(session, groups)
        except Exception as exc:  # noqa: BLE001 - enrichissement : jamais bloquant
            log.warning("SSVC : enrichissement ignore (%s)", exc)
        appliquer_score_fantome(groups)
        if orca_articles:
            groups[SOURCE_ORCA] = orca_articles
            new_links.extend(a.link for a in orca_articles)
        groups = dict(sorted(groups.items(), key=lambda kv: CATEGORY_ORDER.index(kv[1][0].category)))

        reminders: list[dict] = []
        vendors: list[dict] = []
        try:
            already_shown = {c for items in groups.values() for a in items for c in a.cves}
            reminders = kev_reminders(conn, session, today, already_shown)
            vendors = top_vendors(KEV_VULNS, today)
        except Exception as exc:  # noqa: BLE001
            log.warning("Reminders / vendor ranking skipped: %s", exc)

        stats = weekly_stats(conn, today)

        # Journal des scores : sert à ajuster les pondérations au fil des jours
        for items in groups.values():
            for a in items:
                if a.score > 0:
                    m = _metrics(a)
                    log.info("  score %2d %-2s [%s] %s%s", a.score, a.severity, a.source,
                             a.title[:90], f" ({m})" if m else "")

        if not groups and not errors and not PREVIEW:
            # Même un jour calme doit écrire l'état des sources : sans cela, un jour sans
            # nouvel article n'avançait aucun compteur, et une source silencieuse restait
            # indiscernable d'une source morte (B-20).
            record_source_results(conn, SOURCE_RESULTS)
            record_source_runs(conn)
            log.info("Nothing new: no e-mail sent.")
            _etat_run("noop", "nothing_new")
            return 0

        sources_attempted = len(SOURCES_TENTEES)
        totals = compute_totals(groups, total_sources=sources_attempted)
        subject = build_subject(now, totals)

        email_limit = MAX_EMAIL_ARTICLES
        # Un flux peut repondre et ne plus rien publier : invisible dans le bandeau d'erreurs.
        # On ecarte celles qui viennent de livrer ou d'echouer : la base n'est ecrite qu'apres.
        actives_ou_en_erreur = {nom for nom, (ok, erreur, nb) in SOURCE_RESULTS.items()
                               if erreur or nb}
        silent = silent_sources(conn, now, exclure=actives_ou_en_erreur)
        if silent:
            log.info("Silent sources: %s", ", ".join(f"{n} ({a}d/{c})" for n, a, c in silent[:6]))
        # État durable des sources : on écrit d'abord, puis on lit pour le bandeau.
        record_source_results(conn, SOURCE_RESULTS)
        record_source_runs(conn)
        muettes_historique = sources_silencieuses_historique(conn)
        if muettes_historique:
            log.info("Silent sources (historique): %s", ", ".join(muettes_historique[:10]))
        if prune_orphan_sources(conn):
            log.info("Sources retirées du code : lignes d'état supprimées")
        etats_sources = source_statuses(conn, now)
        # Une source morte a peut-être seulement déménagé : on cherche son adresse actuelle,
        # au plus deux par run pour ne pas transformer le rapport en robot d'exploration.
        for etat in [e for e in etats_sources if e["statut"] == "dead" and not e["candidat"]][:2]:
            trouve = discover_feed(session, etat["url"])
            if not trouve:
                continue
            etat["candidat"] = trouve
            if conn is not None:
                try:
                    conn.execute("UPDATE sources SET candidat = ? WHERE nom = ?",
                                 (trouve, etat["nom"]))
                    conn.commit()
                except sqlite3.Error as exc:
                    log.warning("Could not store feed candidate: %s", exc)
            log.info("%s : nouvelle adresse trouvée %s", etat["nom"], trouve)
        # Un flux déplacé n'est pas cassé : il répond, simplement ailleurs. Deux lignes distinctes,
        # sinon un simple changement d'adresse passe pour une panne.
        mouvements = [e for e in etats_sources if e["statut"] == "moved"]
        en_panne = [e for e in etats_sources if e["statut"] in ("dead", "blocked")]
        if en_panne:
            log.info("Sources en panne : %s", ", ".join(
                f"{e['nom']} ({e['statut']}, {e['echecs']})" for e in en_panne[:6]))
        if mouvements:
            log.info("Flux déplacés : %s", ", ".join(
                f"{e['nom']} → {e['candidat'] or e['erreur']}" for e in mouvements[:6]))
        (html_report, text_report, email_limit, html_size,
         text_size) = _rendre_rapport_borne(
             groups, errors, stats, reminders, vendors, max_articles=email_limit,
             silent=silent, fresh=fresh, source_states=en_panne, moved_states=mouvements,
             sources_attempted=sources_attempted, cache_notices=_notes_cache(),
             source_outcomes=list(SOURCE_OUTCOMES.values()))

        # Un rapport dégradé n'est pas un rapport : on ne l'envoie pas, et on n'inscrit pas
        # la journée comme faite. Le créneau suivant réessaiera le même jour.
        reason = degradation_reason(errors, total_sources=sources_attempted)
        if reason and not SEND_IF_DEGRADED and not PREVIEW:
            log.error("%s — no e-mail sent, the day stays open for a later run.", reason)
            _etat_run("degraded", reason)
            return 1

        if PREVIEW:
            for extension, corps in ((".html", html_report), (".txt", text_report)):
                _write_text_atomic(Path(PREVIEW_OUT + extension), corps)
            log.info("Preview: %s.html and %s.txt written, nothing sent, state untouched",
                     PREVIEW_OUT, PREVIEW_OUT)
            _etat_run("preview", "preview_written")
            return 0

        if _rapport_email_trop_lourd(html_size, text_size):
            log.error("Report of %d KB still above MAX_EMAIL_BYTES=%d after reducing to %d "
                      "items — no e-mail sent, the day stays open for a later run.",
                      (html_size + text_size) // 1000, MAX_EMAIL_BYTES, email_limit)
            _etat_run("refused", "report_too_large")
            return 1

        # Source unique du message de partage : le pied du mail vient de l'y calculer
        # (même `displayed`, même `max_articles`) ; ce fichier sert au dépôt
        # SecDailyBrief-social, qui ne recalcule plus rien.
        _write_json_atomic(Path(PARTAGE_FICHIER),
                           construire_partage(groups, max_articles=email_limit, jour=today))

        incertain = False
        try:
            send_email(config, subject, html_report, text_report, copie="rapport")
        except LivraisonIncertaine as exc:
            incertain = True
            # Le serveur a peut-etre accepte le message : renvoyer demain risquerait
            # un doublon. On marque la journee comme faite, et on le dit.
            log.error("E-mail : %s ; le rapport ne sera pas renvoye automatiquement", exc)
        # Archive du rapport envoyé : la page sociale du jour y lira le corps, le digest et
        # les textes de partage. Sous `try` : une archive manquante ne justifie pas de perdre
        # le passage, mais elle est signalée.
        try:
            archiver_rapport(today, html_report, text_report,
                             construire_partage(groups, max_articles=email_limit, jour=today))
        except OSError as exc:
            log.warning("Archive du rapport %s non écrite : %s", today, exc)
        _marquer_journee(conn, today)   # la base, et le marqueur qui la double

        # On ne mémorise qu'APRÈS un envoi réussi : si l'envoi échoue, rien n'est perdu.
        all_links = {a.link for items in groups.values() for a in items}
        shown_links = liens_affiches(groups, email_limit)
        hidden = all_links - shown_links  # coupés par le plafond : ils pourront revenir
        save_seen_links(previous, [link for link in new_links if link not in hidden])
        store_stats(conn, groups, infos, today)
        if orca_etat is not None:
            if orca_etat.get("initial"):
                vus = orca_etat["vus"]
            else:
                vus = dict(orca_etat["anciens"])
                for a in groups.get(SOURCE_ORCA, []):
                    if a.link in shown_links:
                        vus[a.orca["id"]] = a.orca["hash"]
            save_orca_state(vus)

        # Code de sortie non nul si la veille est trop dégradée : le run apparaît en rouge.
        reason = degradation_reason(errors, total_sources=sources_attempted)
        piece_manquante = any(
            d["etat"] == "failed" and d["objet"].startswith("attachment:")
            for d in DELIVERY_RESULTS
        )
        if incertain:
            _etat_run("uncertain", "smtp_delivery_uncertain")
        elif reason:
            _etat_run("degraded", reason)
        elif piece_manquante:
            _etat_run("degraded", "attachment_missing")
        else:
            _etat_run("sent")
        if reason:
            log.error("%s", reason)
            return 1
        if incertain:
            # La journee est marquee pour ne pas dupliquer, mais le run reste rouge : le rapport
            # n'est pas confirme, et le journal le dit.
            return 1
        return 0
    finally:
        if conn is not None:
            conn.close()


# --- Mode alerte : e-mail immédiat pour une faille ou une attaque majeure ---
# Le rapport quotidien reste le seul e-mail « normal ». Ce mode (MODE_ALERTE=1 ou --alerte), lancé
# toutes les quelques heures par un second workflow, n'écrit que s'il trouve un article dont le
# score atteint ALERT_THRESHOLD et qui n'a pas déjà été signalé. Il utilise son propre fichier d'état
# (liens + CVE déjà signalés) : IGNORE_SEEN et seen.json ne le concernent pas.
ALERT_FILE = "alertes_envoyees.json"
ALERT_OUTBOX_FILE = "alertes_en_attente.json"
ALERT_HISTORY_FILE = "alertes_publiees.json"
ALERT_HISTORY_VERSION = 1
ALERT_HISTORY_MAX = 500
ALERT_OUTBOX_MAX = 50
ALERT_MAX_KEYS = 1500
ALERT_THRESHOLD = _env_int("ALERT_THRESHOLD", 14, 1, "SEUIL_ALERTE")
# Seuil abaissé pour ta stack : une faille sur Box, Slack, Teams ou Outlook est signalée plus tôt.
ALERT_STACK_THRESHOLD = _env_int("ALERT_STACK_THRESHOLD", 5, 1)
ALERT_WINDOW_HOURS = _env_int("ALERT_WINDOW_HOURS", 8, 1, "ALERTE_FENETRE_HEURES")
ALERT_MAX = _env_int("ALERT_MAX", 10, 1, "ALERTE_MAX")  # alertes par e-mail ; le reste part au passage suivant
# Canaux de livraison. Le courriel reste actif par défaut ; les webhooks sont une liste JSON
# ([{"type": "slack", "url": …}]) fournie par l'application. Sans aucun canal actif, le
# courriel reprend la main : mieux vaut un envoi de trop qu'une alerte perdue.
ALERT_MAIL = _env_bool("ALERT_MAIL", True)
ALERT_MODE = "--alerte" in sys.argv[1:] or _env_bool("MODE_ALERTE", False)


def _cibles_webhooks() -> list[dict]:
    """Canaux de discussion configurés, relus à chaque appel (le lanceur les remet hors env)."""
    brut = _secret("WEBHOOKS").strip()
    if not brut:
        return []
    try:
        cibles = json.loads(brut)
    except ValueError:
        log.warning("WEBHOOKS illisible : aucun canal de discussion utilise")
        return []
    return [c for c in cibles if isinstance(c, dict)] if isinstance(cibles, list) else []


_RE_MOT_ALERTE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ0-9][A-Za-zÀ-ÖØ-öø-ÿ0-9_.+/-]*")
_ALERT_MOTS_VIDES = frozenset("""
a an the and or for to of in on with from by as at into through than then also more most
such not no if while which who whom whose what where how when could can may might will would
should does do did done is are was were be been being has have had it its this that these
those all any other others new latest update updated vulnerability vulnerabilities security
issue issues flaw flaws affected affecting affects allow allows allowed before after via
using contains contain containing found detected identified exists exist version versions
prior multiple
""".split())
ENTETE_ALERTES = "🚨 New #Cybersecurity alerts"


def mots_cles_alerte(texte: str, complements=(), *, max_mots: int = 5) -> tuple[str, ...]:
    """Quatre ou cinq mots-clés factuels tirés du titre, complétés par des faits du moteur.

    Les mots vides et le préfixe CVE sont écartés ; aucun mot n'est inventé ni traduit.
    Les compléments choisis par l'appelant (known exploited, source, score pour le cyber)
    ne servent qu'à atteindre quatre mots lorsque le titre est court. Cinq au plus sont
    rendus, dans l'ordre du titre.
    """
    brut = re.sub(r"\[[^\]]*\]", " ", str(texte or ""))
    brut = re.sub(r"\bCVE-\d{4}-\d{4,}\b\s*:?", " ", brut, flags=re.IGNORECASE)
    mots: list[str] = []
    vus: set[str] = set()
    for trouve in _RE_MOT_ALERTE.findall(brut):
        mot = trouve.strip("._-")
        cle = mot.casefold()
        if len(mot) < 2 or cle in _ALERT_MOTS_VIDES or cle in vus:
            continue
        vus.add(cle)
        mots.append(mot)
        if len(mots) >= max_mots:
            break
    for complement in complements:
        if len(mots) >= 4:
            break
        propre = " ".join(str(complement).split())
        cle = propre.casefold()
        if len(propre) >= 2 and cle not in vus:
            vus.add(cle)
            mots.append(propre)
    return tuple(mots[:max_mots])


def _identifiant_court_alerte(a: Article, *, kind: str = "cyber") -> str:
    identifiant = _identifiant_alerte(a, kind=kind)
    if identifiant.startswith("cve:"):
        marque = "KEV " if "kev" in str(a.source).casefold() else ""
        return marque + identifiant[4:]
    if identifiant.startswith("ai:"):
        return "AI " + identifiant[3:]
    if identifiant.startswith("lien:"):
        reste = identifiant[5:]
        if not reste.lower().startswith(("http://", "https://")):
            return reste
    return str(a.source or "Alerte")


def resume_alerte_courte(a: Article, *, kind: str = "cyber") -> str:
    """Une ligne compacte du modèle X : identifiant, mots-clés, source, score si utile."""
    complements: list[str] = []
    if kind == "ai":
        infos = a.orca if isinstance(a.orca, dict) else {}
        if infos.get("severity"):
            complements.append("severity " + str(infos["severity"]))
        complements.append("Orca AI Archive")
        complements.append("CC BY 4.0")
    else:
        if "kev" in str(a.source).casefold():
            complements.append("known exploited")
        if a.source:
            complements.append(str(a.source))
        if getattr(a, "score", None) is not None:
            complements.append(f"score {a.score}")
    mots = mots_cles_alerte(a.title, complements)
    return f"{_identifiant_court_alerte(a, kind=kind)}: {', '.join(mots)}"


def _url_alerte_courte(articles: list[Article], *, kind: str, raccourcir=None) -> str:
    jour = datetime.now(TZ).date().isoformat()
    url = PARTAGE_URL_PAGE.format(jour=jour)
    if articles:
        url += "#" + ancre_alerte(_identifiant_alerte(articles[0], kind=kind))
    actif = RACCOURCIR_ALERTES if raccourcir is None else raccourcir
    if callable(actif):
        url = _raccourcir_si_possible(url, actif)
    return url


def message_alerte(articles: list[Article], reste: int = 0) -> str:
    """Modèle X pour Slack/Discord/Telegram : trois lignes maximum et un seul lien."""
    affichees = articles[:3]
    lignes = [ENTETE_ALERTES]
    for article in affichees:
        lignes.append(f"- {resume_alerte_courte(article)}")
    surplus = max(0, len(articles) - len(affichees))
    if surplus:
        lignes.append(f"+{surplus} more on the page")
    if reste > 0:
        lignes.append(f"+{reste} more in the next alert")
    lignes.append(f"Details: {_url_alerte_courte(articles, kind='cyber')}")
    return "\n".join(lignes)


def _texte_telegram(texte) -> str:
    """Une valeur de tiers sur une ligne, sans controle ni mention de masse."""
    propre = " ".join(str(texte or "").split())
    return _sans_mentions_slack(propre).replace("@", "@\u200b")


def messages_alerte_telegram(articles: list[Article]) -> list[str]:
    """Un message structure par alerte majeure, pour Telegram uniquement.

    Le texte est concu pour etre lu sans Markdown (parse_mode absent) : les caracteres
    speciaux des titres tiers restent du texte. Les references multiples sont resumees par
    la source d'origine et notre page detaillee ; aucun contenu d'un tiers n'est recopie.
    """
    messages = []
    for a in articles:
        niveau = "critique" if a.severity == "🔴" else (
            "importante" if a.severity == "🟠" else "de sécurité")
        lignes = [f"🚨 SecDailyBrief — Alerte {niveau}", "",
                  _texte_telegram(a.title)[:300], ""]
        if a.cves:
            lignes.append("CVE : " + ", ".join(_texte_telegram(c) for c in a.cves))
        produit = a.product or "non précisé"
        lignes.append("Produit : " + _texte_telegram(produit))
        indicateurs = []
        if a.cvss is not None:
            indicateurs.append(f"CVSS {a.cvss:.1f}")
        if a.epss is not None:
            indicateurs.append(_format_epss(a.epss))
        indicateurs.append(f"score {a.score}")
        lignes.append("Gravité : " + " · ".join(indicateurs))
        if isinstance(a.date, datetime):
            lignes.append("Publié : " + a.date.astimezone(TZ).strftime("%Y-%m-%d"))
        resume = _resume_public(a)
        if resume and resume.casefold() not in _texte_telegram(a.title).casefold():
            lignes.extend(["", _texte_telegram(resume)[:900]])
        sources = [a.source] if a.source else []
        sources += [str(src) for src, _ in a.also_covered if src and str(src) not in sources]
        if sources:
            lignes.extend(["", "Sources : " + " · ".join(_texte_telegram(s) for s in sources[:4])])
        lignes.append("Détail : " + _url_alerte_courte([a], kind="cyber"))
        messages.append("\n".join(lignes)[:4000])
    return messages


# Un hote est un nom DNS (labels alphanumeriques, tirets a l'interieur, point final tolere) ou
# un litteral IPv6. Un espace, un label vide, un `_` ou un `%` n'en sont pas : `requests`
# echouerait, le repli courriel serait saute, et l'alerte ne serait livree par personne.
HOTE_DNS = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?")


def _hote_valide(hote: str) -> bool:
    """Vrai pour un nom DNS ou un litteral IPv6, faux pour tout le reste.

    Un nom DNS fait au plus 253 octets hors point final ; cinq labels de 63 en font 319 et ne
    sont pas un hote. Un litteral IPv6 est borne par `ipaddress`.
    """
    if not hote:
        return False
    if "%" in hote:                       # zone ID IPv6 (`fe80::1%eth0`) : pas un hote de webhook
        return False
    if ":" in hote:                       # IPv6 : urlsplit a retire les crochets
        try:
            ipaddress.ip_address(hote)
        except ValueError:
            return False
        return True
    if len(hote.rstrip(".")) > 253:
        return False
    return HOTE_DNS.fullmatch(hote) is not None


def _resoudre_adresses(hote: str) -> set[str]:
    """Adresses IP du nom, ou ensemble vide si la resolution echoue."""
    try:
        infos = socket.getaddrinfo(hote, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return set()
    adresses: set[str] = set()
    for info in infos:
        adresse = str(info[4][0]).split("%", 1)[0]
        adresses.add(adresse)
    return adresses


def _ip_litterale(hote: str):
    """Adresse IP d'un litteral, y compris `2130706433`, `127.1` ou `0x7f000001`."""
    try:
        return ipaddress.ip_address(hote)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(hote))
    except OSError:
        return None


class AdresseRefusee(ValueError):
    """Une adresse ou une redirection vers un hote non public a ete refusee."""


_IPV6_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
_IPV6_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV6_COMPATIBLE = ipaddress.IPv6Network("::/96")
_EPINGLES_DNS = threading.local()


def _ip_publique(adresse) -> bool:
    """Vrai si l'adresse est publique, y compris apres un prefixe IPv6 de transition.

    Python 3.11/3.12 declarait globales des adresses NAT64 qui portent une IPv4 privee
    (64:ff9b::169.254.169.254) ou des IPv4-compatibles ::/96. On regarde l'IPv4 portee.
    """
    if isinstance(adresse, ipaddress.IPv6Address):
        if adresse.ipv4_mapped is not None:
            return _ip_publique(adresse.ipv4_mapped)
        if adresse.sixtofour is not None:
            return _ip_publique(adresse.sixtofour)
        if adresse.teredo is not None:
            return all(_ip_publique(membre) for membre in adresse.teredo)
        if adresse in _IPV6_NAT64:
            return _ip_publique(ipaddress.IPv4Address(int(adresse) & 0xFFFFFFFF))
        if adresse in _IPV6_NAT64_LOCAL or adresse in _IPV6_COMPATIBLE:
            return False
    return adresse.is_global and not adresse.is_multicast


def _proxy_actif(session, url: str) -> bool:
    """Vrai si requests choisirait un proxy (session ou environnement) pour cette URL."""
    try:
        from requests.utils import get_environ_proxies, select_proxy
    except ImportError:
        # Stubs hors ligne de _check_veille.py : pas de couche proxy a interroger.
        return False

    proxies: dict = {}
    if getattr(session, "trust_env", False):
        proxies.update(get_environ_proxies(url))
    proxies.update(getattr(session, "proxies", None) or {})
    return bool(select_proxy(url, proxies))


def _adresses_publiques(hote: str, *, proxy_autorise: bool = False
                        ) -> tuple[bool, tuple[str, ...]]:
    """(hote public, adresses validees). Vide est permis derriere un proxy actif."""
    hote = hote.rstrip(".").lower()
    if not hote or hote in ("localhost", "localhost.localdomain") or hote.endswith(
            (".local", ".localhost", ".internal")):
        return False, ()
    if not _hote_valide(hote):
        return False, ()
    adresse = _ip_litterale(hote)
    if adresse is not None:
        if not _ip_publique(adresse):
            return False, ()
        return True, (str(adresse),)
    adresses = _resoudre_adresses(hote)
    if not adresses:
        return (True, ()) if proxy_autorise else (False, ())
    for texte in adresses:
        try:
            if not _ip_publique(ipaddress.ip_address(texte)):
                return False, ()
        except ValueError:
            return False, ()
    return True, tuple(sorted(adresses))


def _hote_public(hote: str, *, proxy_autorise: bool = False) -> bool:
    """Vrai si l'hote est public, apres resolution de toutes ses adresses."""
    return _adresses_publiques(hote, proxy_autorise=proxy_autorise)[0]


def _url_publique(cible: str, *, proxy_autorise: bool = False) -> bool:
    """Vrai si l'URL vise un hote public, verifie par resolution DNS."""
    try:
        morceaux = urlsplit(cible)
    except ValueError:
        return False
    if morceaux.scheme not in ("http", "https"):
        return False
    return _hote_public(morceaux.hostname or "", proxy_autorise=proxy_autorise)


def _installer_epingle_dns() -> None:
    """Enveloppe urllib3.create_connection pour utiliser l'IP deja validee du fil."""
    from urllib3.util import connection as _connexion

    if getattr(_connexion.create_connection, "_sdb_epingle", False):
        return
    original = _connexion.create_connection

    def avec_epingle(address, *args, **kwargs):
        epingle = getattr(_EPINGLES_DNS, "courant", None)
        if epingle is not None:
            hote, adresses = epingle
            if str(address[0]).rstrip(".").lower() == hote and adresses:
                derniere = None
                for adresse in adresses:
                    try:
                        return original((adresse, address[1]), *args, **kwargs)
                    except OSError as exc:
                        derniere = exc
                if derniere is not None:
                    raise derniere
        return original(address, *args, **kwargs)

    avec_epingle._sdb_epingle = True
    _connexion.create_connection = avec_epingle


@contextlib.contextmanager
def _epingle_dns(hote: str, adresses: tuple[str, ...]):
    precedent = getattr(_EPINGLES_DNS, "courant", None)
    _EPINGLES_DNS.courant = (hote.rstrip(".").lower(), adresses)
    try:
        yield
    finally:
        if precedent is None:
            with contextlib.suppress(AttributeError):
                del _EPINGLES_DNS.courant
        else:
            _EPINGLES_DNS.courant = precedent


MAX_REDIRECTIONS = 30   # valeur par defaut de requests, conservee pour les flux legitimes


def _doit_retirer_auth(ancienne: str, nouvelle: str) -> bool:
    """Meme regle que `requests.Session.should_strip_auth` : hote, schema ou port."""
    try:
        a, b = urlsplit(ancienne), urlsplit(nouvelle)
        if (a.hostname or "").lower() != (b.hostname or "").lower():
            return True
        if a.scheme == "http" and b.scheme == "https":
            return False
        if a.scheme != b.scheme:
            return True
        port_a = a.port if a.port is not None else (443 if a.scheme == "https" else 80)
        port_b = b.port if b.port is not None else (443 if b.scheme == "https" else 80)
        return port_a != port_b
    except ValueError:
        return True


def _get_publique(session, url: str, *, https_seulement: bool = False,
                 refuser_redirections: bool = False, **options):
    """GET qui ne suit une redirection que si sa cible reste publique.

    La resolution validee est epinglee dans urllib3 pour que la connexion ne refasse pas
    une seconde resolution DNS (rebinding). Derriere un proxy, le nom est resolu par lui.
    """
    if _budget_epuise():
        raise BudgetCollecteEpulse("budget de collecte epuise")
    cible = url
    options_courantes = dict(options)
    for _ in range(MAX_REDIRECTIONS + 1):
        try:
            morceaux = urlsplit(cible)
        except ValueError as exc:
            raise AdresseRefusee(f"URL invalide : {cible}") from exc
        if https_seulement and morceaux.scheme.lower() != "https":
            raise AdresseRefusee(f"https requis : {cible}")
        proxy = _proxy_actif(session, cible)
        publique, adresses = _adresses_publiques(
            morceaux.hostname or "", proxy_autorise=bool(proxy))
        if not publique:
            raise AdresseRefusee(f"hote non public : {cible}")
        epingle = contextlib.nullcontext()
        if not proxy and adresses and isinstance(session, requests.Session):
            _installer_epingle_dns()
            epingle = _epingle_dns(morceaux.hostname or "", adresses)
        with epingle:
            reponse = session.get(cible, allow_redirects=False, **options_courantes)
        code = int(getattr(reponse, "status_code", 0) or 0)
        if code not in (301, 302, 303, 307, 308):
            return reponse
        if refuser_redirections:
            # L'appelant ferme la réponse non 200. Utile quand l'en-tête porte un secret
            # propre au service (X-OTX-API-KEY) que requests ne retirerait pas seul.
            return reponse
        location = (getattr(reponse, "headers", None) or {}).get("Location")
        if not location:
            return reponse
        fermer = getattr(reponse, "close", None)
        if callable(fermer):
            with contextlib.suppress(OSError):
                fermer()
        suivante = urljoin(cible, str(location))
        if _doit_retirer_auth(cible, suivante):
            entetes = options_courantes.get("headers")
            if entetes:
                options_courantes["headers"] = {
                    cle: valeur for cle, valeur in entetes.items()
                    if cle.lower() not in ("authorization", "proxy-authorization", "cookie")}
        cible = suivante
    raise AdresseRefusee("trop de redirections")


def _cible_utilisable(cible: dict) -> bool:
    """Le canal sera-t-il tente ? La meme regle des deux cotes.

    `main_alert` s'en sert pour decider du repli courriel : une liste de webhooks non vide ne
    prouve rien, un webhook sans URL, sans hote ou avec un schema exotique n'est pas un canal.
    Sans ce partage, le repli se decidait sur une liste que l'envoi ignorait.
    """
    genre = str(cible.get("type") or "").lower()
    if genre in ("slack", "discord"):
        try:
            morceaux = urlsplit(str(cible.get("url") or "").strip())
            port = morceaux.port     # ValueError si le port n'est pas numerique ou hors bornes
        except ValueError:
            return False
        hote = morceaux.hostname or ""
        # `netloc` ne suffit pas : `http://:8080` a un netloc et pas d'hote, `http://ho st:8080`
        # a un hote qui n'en est pas un. Le port vide (`http://host:`) n'est pas un port.
        if morceaux.netloc.endswith(":"):
            return False
        # HTTPS par defaut : l'URL d'un webhook est le secret, et le texte des alertes la suit.
        # Un serveur auto-heberge en http garde une porte explicite (WEBHOOKS_HTTP=1).
        schema_ok = morceaux.scheme == "https" or (
            morceaux.scheme == "http" and os.environ.get("WEBHOOKS_HTTP", "").strip() == "1")
        return (schema_ok
                and _hote_valide(hote)
                and (port is None or 0 < port < 65536))
    if genre == "telegram":
        return bool(str(cible.get("token") or "").strip()
                    and str(cible.get("chat") or "").strip())
    if genre == "bluesky":
        identifiant = str(cible.get("identifier") or "").strip()
        motdepasse = str(cible.get("password") or "").strip()
        if (not identifiant or not motdepasse or len(identifiant) > 253
                or len(motdepasse) > 256 or any(c.isspace() for c in motdepasse)):
            return False
        return bool(
            re.fullmatch(r"@?[A-Za-z0-9][A-Za-z0-9._-]{0,252}", identifiant)
            or re.fullmatch(r"did:[a-z]+:[A-Za-z0-9._:-]{1,240}", identifiant))
    return False


#: Balises de diffusion Slack qu'un titre de flux pourrait faire declencher.
_MENTIONS_SLACK = re.compile(r"<![^>]*>|<@[^>]*>", re.IGNORECASE)


def _sans_mentions_slack(texte: str) -> str:
    """Neutralise les balises de diffusion Slack d'un texte venu d'un flux.

    `<text>` est la syntaxe de lien de Slack : un titre qui contient `<!channel>` enverrait
    une notification a tout le salon. On rend les chevrons litteraux (`&lt;` s'affiche `<`).
    """
    return _MENTIONS_SLACK.sub(
        lambda m: m.group(0).replace("<", "&lt;").replace(">", "&gt;"), texte)


#: Codes qui meritent une seconde tentative : limite de debit et pannes passageres.
_CODES_REESSAYABLES = frozenset({429, 500, 502, 503, 504})
#: Trois essais, et une attente bornee : un run d'alerte ne doit pas depenser son budget ici.
_ESSAIS_WEBHOOK = 3
_ATTENTE_WEBHOOK_MAX = 10.0


def _attente_webhook(reponse, tentative: int) -> float:
    """Delai avant l'essai suivant : `Retry-After` s'il est court, sinon backoff 2, 4 s."""
    entetes = getattr(reponse, "headers", None) or {}
    valeur = str(entetes.get("Retry-After") or "").strip()
    if valeur:
        try:
            return min(_ATTENTE_WEBHOOK_MAX, max(0.0, float(valeur)))
        except ValueError:
            pass                      # une date HTTP n'est pas un nombre de secondes
    return float(2 ** tentative)


def _echec_webhook_avant_envoi(exc: BaseException) -> bool:
    """Vrai seulement si la tentative n'a pas pu transmettre la requete.

    Une connexion refusee, une resolution DNS impossible ou un depart TLS refuse sont
    certains : rien n'est parti. Un delai de lecture ou une coupure apres l'envoi peut au
    contraire avoir livre et reste incertain. La cause urllib3 est examinee sans supposer
    que ``requests`` l'aplatit.
    """
    if isinstance(exc, (requests.exceptions.ConnectTimeout,
                        requests.exceptions.InvalidURL,
                        requests.exceptions.InvalidSchema,
                        requests.exceptions.MissingSchema,
                        requests.exceptions.URLRequired,
                        requests.exceptions.InvalidHeader,
                        requests.exceptions.ProxyError)):
        return True
    vus: set[int] = set()

    def explorer(courant: BaseException, profondeur: int) -> bool:
        if id(courant) in vus or profondeur > 12:
            return False
        vus.add(id(courant))
        if isinstance(courant, requests.exceptions.SSLError):
            return True
        if type(courant).__name__ in {
                "NewConnectionError", "NameResolutionError", "ConnectTimeoutError"}:
            return True
        candidats = [getattr(courant, "reason", None), courant.__cause__, courant.__context__]
        candidats += list(courant.args)
        return any(isinstance(candidat, BaseException)
                   and explorer(candidat, profondeur + 1) for candidat in candidats)

    return explorer(exc, 0)


def _bluesky_rkey(texte: str) -> str:
    """TID déterministe dérivé du texte : une même alerte ne crée jamais deux posts."""
    empreinte = hashlib.sha256(texte.encode("utf-8")).digest()
    nombre = int.from_bytes(empreinte[:8], "big") & ((1 << 63) - 1)
    chiffres: list[str] = []
    for _ in range(13):
        chiffres.append(_BLUESKY_TID_ALPHABET[nombre & 31])
        nombre >>= 5
    return "".join(reversed(chiffres))


def _bluesky_facettes(texte: str) -> list[dict]:
    """Liens cliquables d'un post Bluesky, avec des decalages en octets UTF-8."""
    resultat: list[dict] = []
    for trouve in _PARTAGE_URL.finditer(texte):
        url = trouve.group(0)
        uri = url if url.lower().startswith(("https://", "http://")) else "https://" + url
        resultat.append({
            "index": {
                "byteStart": len(texte[:trouve.start()].encode("utf-8")),
                "byteEnd": len(texte[:trouve.end()].encode("utf-8")),
            },
            "features": [{"$type": "app.bsky.richtext.facet#link", "uri": uri}],
        })
    return resultat


def _bluesky_code_erreur(corps: bytes) -> str:
    """Code d'erreur court d'une reponse AT Protocol, jamais le message brut."""
    try:
        donnees = json.loads(corps.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ""
    code = donnees.get("error") if isinstance(donnees, dict) else None
    if isinstance(code, str) and len(code) <= 64 and code.replace("_", "").isalnum():
        return code
    return ""


def _poster_bluesky_detail(identifiant: str, mot_de_passe: str, texte: str
                           ) -> tuple[int, str, str]:
    """Publie un post via AT Protocol ; (code, raison, etat de livraison).

    La cle d'enregistrement derive du texte : une reprise du meme message retombe sur le
    meme enregistrement. Un enregistrement existant au texte different n'est jamais ecrase.
    Les secrets ne sont ni journalises ni renvoyes dans la raison.
    """
    if _partage_longueur_bluesky(texte) > PARTAGE_LIMITE_BLUESKY:
        return 0, "message Bluesky trop long", "failed"
    if len(texte.encode("utf-8")) > 3000:
        return 0, "message Bluesky trop volumineux", "failed"
    identifiant = identifiant.strip()
    mot_de_passe = mot_de_passe.strip()
    if identifiant.startswith("@"):
        identifiant = identifiant[1:]
    try:
        reponse = requests.post(
            BLUESKY_PDS + "/xrpc/com.atproto.server.createSession",
            json={"identifier": identifiant, "password": mot_de_passe},
            timeout=15, allow_redirects=False)
    except requests.RequestException as exc:
        return 0, "Bluesky createSession : " + _raison_courte(exc), "failed"
    try:
        code = int(reponse.status_code)
        corps = reponse.content
    finally:
        reponse.close()
    if code != 200:
        return 0, f"Bluesky createSession : HTTP {code}", "failed"
    try:
        session = json.loads(corps.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return 0, "Bluesky createSession : reponse illisible", "failed"
    did = session.get("did") if isinstance(session, dict) else None
    jeton = session.get("accessJwt") if isinstance(session, dict) else None
    if not isinstance(did, str) or not did.startswith("did:") or not isinstance(jeton, str):
        return 0, "Bluesky createSession : reponse sans did ni accessJwt", "failed"
    entetes = {"Authorization": f"Bearer {jeton}", "Accept": "application/json"}
    cle = _bluesky_rkey(texte)
    try:
        reponse = requests.get(
            BLUESKY_PDS + "/xrpc/com.atproto.repo.getRecord",
            params={"repo": did, "collection": BLUESKY_COLLECTION, "rkey": cle},
            headers=entetes, timeout=15, allow_redirects=False)
    except requests.RequestException as exc:
        return 0, "Bluesky getRecord : " + _raison_courte(exc), "failed"
    try:
        code = int(reponse.status_code)
        corps = reponse.content
    finally:
        reponse.close()
    if code == 200:
        try:
            existant = json.loads(corps.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return 0, "Bluesky getRecord : reponse illisible", "failed"
        valeur = existant.get("value") if isinstance(existant, dict) else None
        texte_existant = valeur.get("text") if isinstance(valeur, dict) else None
        if texte_existant != texte:
            return 0, f"Bluesky : l'enregistrement {cle} existe avec un autre texte", "failed"
        return 200, "", "delivered"
    if code == 400 and _bluesky_code_erreur(corps) == "RecordNotFound":
        pass
    elif code == 400:
        detail = _bluesky_code_erreur(corps)
        return 0, f"Bluesky getRecord : HTTP 400 {detail}".strip(), "failed"
    else:
        return 0, f"Bluesky getRecord : HTTP {code}", "failed"
    enregistrement = {
        "$type": BLUESKY_COLLECTION,
        "text": texte,
        "createdAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "langs": ["en"],
        "facets": _bluesky_facettes(texte),
    }
    charge = {
        "repo": did,
        "collection": BLUESKY_COLLECTION,
        "rkey": cle,
        "validate": True,
        "record": enregistrement,
    }
    try:
        reponse = requests.post(
            BLUESKY_PDS + "/xrpc/com.atproto.repo.putRecord",
            json=charge,
            headers={**entetes, "Content-Type": "application/json"},
            timeout=15, allow_redirects=False)
    except requests.RequestException as exc:
        return 0, "Bluesky putRecord : " + _raison_courte(exc), "uncertain"
    try:
        code = int(reponse.status_code)
        corps = reponse.content
    finally:
        reponse.close()
    if code in (200, 201):
        try:
            resultat = json.loads(corps.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return 0, "Bluesky putRecord : reponse illisible", "uncertain"
        if isinstance(resultat, dict) and isinstance(resultat.get("uri"), str):
            return code, "", "delivered"
        return 0, "Bluesky putRecord : reponse sans uri", "uncertain"
    if 400 <= code < 500:
        detail = _bluesky_code_erreur(corps)
        return 0, f"Bluesky putRecord : HTTP {code} {detail}".strip(), "failed"
    return 0, f"Bluesky putRecord : HTTP {code}", "uncertain"


def _poster_webhook_detail(url: str, charge: dict) -> tuple[int, str, str]:
    """POST avec reessais bornes ; (code HTTP, raison, etat de livraison).

    Un 429 ou un 5xx est rejoue — c'est la limite de debit de Slack ou Telegram, ou une panne
    passagere — un 404, un 401 ou une redirection ne l'est pas. La redirection n'est jamais
    suivie : `requests` rejouerait le corps vers l'hote que le repondeur designe, et l'URL d'un
    webhook est le secret. Une exception reseau apres l'envoi peut avoir livre : elle est
    incertaine, pas certaine d'avoir echoue.
    """
    derniere = ""
    incertain = False
    for tentative in range(1, _ESSAIS_WEBHOOK + 1):
        reponse = None
        try:
            # `stream=True` : seul le statut nous interesse. Sans lui, `requests` lit le
            # corps entier avant de rendre la main, et un point de terminaison hostile
            # pouvait gonfler la memoire du moteur (M-102, audit du 13 decembre 2026).
            reponse = requests.post(url, json=charge, timeout=15, allow_redirects=False,
                                    stream=True)
        except requests.RequestException as exc:
            derniere = _raison_courte(exc)
            if not _echec_webhook_avant_envoi(exc):
                incertain = True
        else:
            code = int(reponse.status_code)
            reponse.close()
            if code not in _CODES_REESSAYABLES:
                if 200 <= code < 300:
                    etat = "delivered"
                else:
                    etat = "uncertain" if incertain else "failed"
                return code, "", etat
            derniere = f"HTTP {code}"
        if tentative < _ESSAIS_WEBHOOK:
            time.sleep(_attente_webhook(reponse, tentative))
    return 0, derniere, ("uncertain" if incertain else "failed")


def _poster_webhook(url: str, charge: dict) -> tuple[int, str]:
    """Signature historique de ``_poster_webhook_detail`` pour les appelants et tests."""
    code, raison, _ = _poster_webhook_detail(url, charge)
    return code, raison


def poster_alertes(texte: str, *,
                   cibles: list[tuple[int, dict]] | None = None,
                   textes_telegram: list[str] | None = None,
                   texte_bluesky: str | None = None) -> int:
    """Publie l'alerte sur les canaux de discussion configurés ; renvoie le nombre de succès.

    Un webhook est un secret : l'URL suffit à publier. Un échec est journalisé et n'empêche
    pas les autres canaux. C'est un second canal : il double l'e-mail quand celui-ci part, et
    le remplace quand celui-ci échoue — jamais l'inverse : un webhook qui échoue n'a pas de
    repli courriel, l'alerte reste non mémorisée et repart au créneau suivant (limite S-13).
    """
    choisies = (list(enumerate(_cibles_webhooks(), 1))
                if cibles is None else list(cibles))
    if not choisies:
        return 0
    publies = 0
    for position, cible in choisies:
        genre = str(cible.get("type") or "").lower()
        genre_sur = genre if re.fullmatch(r"[a-z0-9_-]{1,20}", genre) else "inconnu"
        canal = f"webhook:{position}:{genre_sur}"
        if not _cible_utilisable(cible):
            # `genre` vient de la configuration : ne jamais le journaliser tel quel, un
            # `type` mal rempli peut contenir l'URL du webhook, donc son secret (C-101).
            log.warning("Canal %d incomplet ou inutilisable : ignore", position)
            _ajouter_livraison(canal, "message", "skipped")
            continue
        if genre == "bluesky":
            nom = "Bluesky"
            contenu = texte_bluesky if isinstance(texte_bluesky, str) and texte_bluesky else texte
            code, raison, etat_livraison = _poster_bluesky_detail(
                str(cible.get("identifier") or "").strip(),
                str(cible.get("password") or ""), contenu)
            _ajouter_livraison(canal, "message", etat_livraison)
            if 200 <= code < 300:
                publies += 1
                log.info("Alerte publiee sur %s", nom)
            elif code:
                log.warning("Alerte %s refusee : HTTP %s", nom, code)
            else:
                log.warning("Alerte %s : %s", nom, raison or "aucun essai n'a abouti")
            continue
        if genre == "slack":
            nom = "Slack"
            url = str(cible["url"])
            charge = {"text": _sans_mentions_slack(texte)}
        elif genre == "discord":
            nom = "Discord"
            url = str(cible["url"])
            charge = {"content": texte[:1900], "allowed_mentions": {"parse": []}}
        else:                   # telegram : token et chat garantis par _cible_utilisable
            nom = "Telegram"
            url = f"https://api.telegram.org/bot{cible['token']}/sendMessage"
            blocs = [str(t).strip() for t in (textes_telegram or [texte]) if str(t).strip()]
            contenu = "\n\n────────────\n\n".join(blocs or [texte])[:4096]
            charge = {"chat_id": str(cible["chat"]), "text": contenu}
        code, raison, etat_livraison = _poster_webhook_detail(url, charge)
        _ajouter_livraison(canal, "message", etat_livraison)
        if 200 <= code < 300:
            publies += 1
            log.info("Alerte publiee sur %s", nom)
        elif code:
            # Un 404, un 500 ou un webhook revoque produisait la meme ligne qu'un succes :
            # « Alerte publiee » alors que rien n'etait parti. Pour un canal d'alerte, c'est
            # le pire des messages.
            log.warning("Alerte %s refusee : HTTP %s", nom, code)
        else:
            log.warning("Alerte %s : %s", nom, raison or "aucun essai n'a abouti")
    return publies


def _lire_alertes_en_attente() -> list[dict]:
    """Messages d'alerte dont un canal a echoue, sans URL ni adresse."""
    try:
        donnees = json.loads(Path(ALERT_OUTBOX_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if (not isinstance(donnees, dict) or donnees.get("version") != 1
            or not isinstance(donnees.get("messages"), list)):
        return []
    propres: list[dict] = []
    for item in donnees["messages"]:
        if not isinstance(item, dict):
            continue
        canal, payload = item.get("canal"), item.get("payload")
        if not isinstance(canal, str) or not isinstance(payload, dict):
            continue
        if canal == "email":
            if not all(isinstance(payload.get(c), str)
                       for c in ("subject", "html", "text")):
                continue
            propre = {"canal": "email", "payload": {
                "subject": payload["subject"], "html": payload["html"],
                "text": payload["text"],
            }}
        elif re.fullmatch(r"webhook:\d+:[a-z0-9_-]{1,20}", canal):
            if not isinstance(payload.get("text"), str):
                continue
            charge = {"text": payload["text"]}
            if isinstance(payload.get("textes"), list) and all(
                    isinstance(t, str) for t in payload["textes"]):
                charge["textes"] = payload["textes"]
            t_bsky = payload.get("texte_bluesky")
            if (isinstance(t_bsky, str) and t_bsky
                    and _partage_longueur_bluesky(t_bsky) <= PARTAGE_LIMITE_BLUESKY
                    and len(t_bsky.encode("utf-8")) <= 3000):
                charge["texte_bluesky"] = t_bsky
            propre = {"canal": canal, "payload": charge}
        else:
            continue
        propres.append(propre)
    return propres[:ALERT_OUTBOX_MAX]


def _ecrire_alertes_en_attente(messages: list[dict]) -> None:
    if len(messages) > ALERT_OUTBOX_MAX:
        perdues = len(messages) - ALERT_OUTBOX_MAX
        log.error("File d'alertes en attente : %d message(s) au-dela du plafond de %d ; "
                  "%d alerte(s) perdue(s) pour la relance",
                  len(messages), ALERT_OUTBOX_MAX, perdues)
        messages = messages[:ALERT_OUTBOX_MAX]
    _write_json_atomic(ALERT_OUTBOX_FILE, {"version": 1, "messages": messages})


def _cible_webhook_par_canal(canal: str, canaux: list[dict]):
    correspondance = re.fullmatch(r"webhook:(\d+):([a-z0-9_-]{1,20})", canal)
    if not correspondance:
        return None
    position = int(correspondance.group(1))
    if not 1 <= position <= len(canaux):
        return None
    cible = canaux[position - 1]
    genre = str(cible.get("type") or "").lower()
    if (genre if re.fullmatch(r"[a-z0-9_-]{1,20}", genre) else "inconnu") != correspondance.group(2):
        return None
    return position, cible


def _retenter_alertes_en_attente(config, canaux: list[dict], utilisables: list[dict]
                                 ) -> tuple[int, int]:
    """Relance uniquement les messages des canaux en echec non confirme.

    Un canal qui a livre n'est jamais sollicite de nouveau pour ce lot. Un resultat
    incertain n'est pas rejoue automatiquement : le serveur peut avoir recu le message.
    """
    messages = _lire_alertes_en_attente()
    if not messages:
        return 0, 0
    restants: list[dict] = []
    livres = 0
    for item in messages:
        canal, payload = item["canal"], item["payload"]
        avant = len(DELIVERY_RESULTS)
        if canal == "email":
            if not config:
                restants.append(item)
                continue
            try:
                send_email(config, payload["subject"], payload["html"], payload["text"])
            except Exception:  # noqa: BLE001 - le resultat par canal est deja trace
                pass
        else:
            cible_info = _cible_webhook_par_canal(canal, canaux)
            if cible_info is None or not _cible_utilisable(cible_info[1]):
                restants.append(item)
                continue
            options = {"cibles": [cible_info]}
            if payload.get("textes"):
                options["textes_telegram"] = payload["textes"]
            if payload.get("texte_bluesky"):
                options["texte_bluesky"] = payload["texte_bluesky"]
            poster_alertes(payload["text"], **options)
        etats = [d["etat"] for d in DELIVERY_RESULTS[avant:]
                 if d["canal"] == canal and d["objet"] == "message"]
        if "delivered" in etats:
            livres += 1
        elif "uncertain" in etats:
            log.warning("Relance de %s incertaine : pas de nouvelle tentative automatique", canal)
        else:
            restants.append(item)
    if restants != messages:
        _ecrire_alertes_en_attente(restants)
    return livres, len(restants)


def _mettre_echecs_partiels_en_attente(
        courrier: tuple[str, str, str] | None, livraisons_courriel: list[dict],
        texte_webhook: str | None, livraisons_webhook: list[dict],
        textes_telegram: list[str] | None = None,
        texte_bluesky: str | None = None) -> None:
    """Après une livraison partielle, garde seulement les canaux explicitement en échec."""
    nouveaux: list[dict] = []
    if courrier is not None and any(
            d["canal"] == "email" and d["objet"] == "message" and d["etat"] == "failed"
            for d in livraisons_courriel):
        subject, html_body, text_body = courrier
        nouveaux.append({"canal": "email", "payload": {
            "subject": subject, "html": html_body, "text": text_body}})
    if texte_webhook is not None:
        for livraison in livraisons_webhook:
            if (livraison.get("canal", "").startswith("webhook:")
                    and livraison.get("objet") == "message"
                    and livraison.get("etat") == "failed"):
                payload = {"text": texte_webhook}
                if ":telegram" in str(livraison.get("canal", "")) and textes_telegram:
                    payload["textes"] = textes_telegram
                if (":bluesky" in str(livraison.get("canal", "")) and texte_bluesky
                        and isinstance(texte_bluesky, str)):
                    payload["texte_bluesky"] = texte_bluesky
                nouveaux.append({"canal": livraison["canal"], "payload": payload})
    if not nouveaux:
        return
    existants = _lire_alertes_en_attente()
    vus = {(m["canal"], json.dumps(m["payload"], sort_keys=True)) for m in existants}
    for nouveau in nouveaux:
        cle = (nouveau["canal"], json.dumps(nouveau["payload"], sort_keys=True))
        if cle not in vus:
            existants.append(nouveau)
            vus.add(cle)
    _ecrire_alertes_en_attente(existants)


def load_alert_state() -> tuple[list[str], bool]:
    """(cles deja signalees dans l'ordre, fichier lisible ?).

    Un fichier absent est un premier lancement : on amorce sans envoyer de rafale. Un fichier
    present mais illisible (tronque, JSON invalide) n'est pas un premier lancement : le prendre
    pour tel marquerait les alertes du moment comme envoyees sans qu'aucune ne parte. On le
    declare lisible pour reemettre, et on le dit.
    """
    chemin = Path(ALERT_FILE)
    if not chemin.exists():
        return [], False
    try:
        data = json.loads(chemin.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.error("Etat d'alerte illisible (%s) : rien ne sera marque sans envoi", exc)
        return [], True
    if not isinstance(data, list):
        log.error("Etat d'alerte de forme inattendue : rien ne sera marque sans envoi")
        return [], True
    return [str(x) for x in data], True


def _alert_keys(a: Article) -> list[str]:
    return [a.link] + [link for _, link in a.also_covered] + [f"cve:{c}" for c in a.cves]


def save_alert_state(previous: list[str], articles: list[Article]) -> None:
    known = set(previous)
    keys = list(previous)
    for a in articles:
        for key in _alert_keys(a):
            if key not in known:
                known.add(key)
                keys.append(key)
    _write_json_atomic(ALERT_FILE, keys[-ALERT_MAX_KEYS:])


def _lien_http_sur(url: str) -> str | None:
    """URL http(s) sûre pour un lien public, sinon None (pas de javascript: publié)."""
    return url if _url_partage_http_sure(url) else None


def _entree_alerte_publiee(a: Article, kind: str, moment: datetime) -> dict:
    """Une alerte réellement livrée, dans une forme lisible par la page publique."""
    cves = [str(c) for c in a.cves]
    identifiant = _identifiant_alerte(a, kind=kind)
    if kind == "ai":
        infos = a.orca if isinstance(a.orca, dict) else {}
        autres = []
        for source in infos.get("sources", [])[:5]:
            if not isinstance(source, dict):
                continue
            lien = _lien_http_sur(str(source.get("url") or "").strip())
            if lien:
                autres.append({"source": str(source.get("label") or lien), "lien": lien})
        gravite = str(infos.get("severity") or a.severity or "")
    elif kind == "cyber":
        autres = [
            {"source": str(source), "lien": lien}
            for source, lien in a.also_covered
            if _lien_http_sur(str(lien).strip())
        ]
        gravite = str(a.severity or "")
    else:
        raise ValueError(f"type d'alerte inconnu : {kind!r}")
    return {
        "id": identifiant,
        "type": kind,
        "publiee_le": moment.isoformat(timespec="seconds"),
        "titre": " ".join(str(a.title).split()),
        "resume": _resume_public(a),
        "source": str(a.source),
        "score": int(a.score) if kind == "cyber" else None,
        "gravite": gravite,
        "cves": cves,
        "lien": _lien_http_sur(str(a.link).strip()),
        "autres": autres,
    }


def enregistrer_alertes_publiees(
    articles: list[Article], *, kind: str = "cyber", moment: datetime | None = None
) -> bool:
    """Ajoute les alertes effectivement livrées à ``alertes_publiees.json``.

    Ce journal séparé de ``alertes_envoyees.json`` (clés d'idempotence) alimente la
    section « alertes immédiates » de la page auto-hébergée. Il n'est écrit qu'après
    une livraison réussie ; une panne d'écriture est signalée sans masquer l'alerte.
    """
    chemin = Path(ALERT_HISTORY_FILE)
    historique: list[dict] = []
    try:
        brut = json.loads(chemin.read_text(encoding="utf-8"))
    except FileNotFoundError:
        brut = []
    except (OSError, ValueError) as exc:
        log.warning("Historique des alertes illisible (%s), nouveau départ", exc)
        brut = []
    if isinstance(brut, dict) and isinstance(brut.get("alertes"), list):
        historique = [x for x in brut["alertes"] if isinstance(x, dict)]
    elif isinstance(brut, list):
        historique = [x for x in brut if isinstance(x, dict)]
    quand = moment or datetime.now(TZ)
    historique.extend(_entree_alerte_publiee(a, kind, quand) for a in articles)
    ok = _write_json_atomic(
        chemin, {"version": ALERT_HISTORY_VERSION, "alertes": historique[-ALERT_HISTORY_MAX:]}
    )
    if not ok:
        log.warning("Les alertes sont livrées mais leur historique public n'a pas ete ecrit")
    return ok


def already_alerted(a: Article, known: set[str]) -> bool:
    if a.link in known:
        return True
    return bool(a.cves) and all(f"cve:{c}" in known for c in a.cves)


def _alert_floor(a: Article) -> int:
    """Seuil d'alerte applicable à un article : plus bas s'il concerne ta stack."""
    return ALERT_STACK_THRESHOLD if a.stack else ALERT_THRESHOLD


def preselect(groups: dict[str, list[Article]], known: set[str]) -> dict[str, list[Article]]:
    """Garde les articles qui pourraient atteindre le seuil après tous les enrichissements.

    La marge couvre désormais aussi la corroboration (trois sources fortes) et le SSVC
    complet (actif, automatisable, impact total). Sans elle, un article sous le seuil que
    l'une de ces deux étapes aurait fait franchir était écarté avant de pouvoir l'être.
    """
    marge_cve = (enrichment_bonus(1.0, 10.0)
                 + max(CORROBORATION_BONUS, CORROBORATION_BONUS_DEUX)
                 + _ssvc_bonus({"Exploitation": "active", "Automatable": "yes",
                                "Technical Impact": "total"})[0])
    kept: dict[str, list[Article]] = {}
    for source, items in groups.items():
        selected = [a for a in items
                    if not already_alerted(a, known)
                    and a.source not in SOURCES_SANS_ALERTE_SEULE
                    and (a.incident_officiel
                         or a.score + (marge_cve if a.cves else 0) >= _alert_floor(a))]
        if selected:
            kept[source] = selected
    return kept


def choose_alerts(groups: dict[str, list[Article]], known: set[str]) -> list[Article]:
    """Articles majeurs (score >= seuil) pas encore signalés, du plus grave au moins grave."""
    selected = [a for items in groups.values() for a in items
                if (a.incident_officiel or a.score >= _alert_floor(a))
                and not already_alerted(a, known)
                and a.source not in SOURCES_SANS_ALERTE_SEULE]
    # Les divulgations officielles d'incident sont classes en tete : leur score ordinaire
    # reste bas (poids de source) et serait coupe par la troncature ALERT_MAX.
    selected.sort(key=lambda a: (a.incident_officiel, a.score, a.volume, a.date),
                  reverse=True)
    return selected


def render_alert(articles: list[Article], remaining: int) -> tuple[str, str, str]:
    """(sujet, html, texte) de l'e-mail d'alerte."""
    def clean(txt: str) -> str:
        return " ".join(str(txt).split())  # pas de retour à la ligne dans un en-tête ou une ligne

    subject = f"🚨 Cyber alert: {clean(articles[0].title)[:110]}"
    if len(articles) > 1:
        subject += f" (+{len(articles) - 1})"
    partage = construire_partage_alerte(articles, raccourcir=RACCOURCIR_ALERTES)
    blocks_html, blocks_text = [], []
    for a in articles:
        badges, metrics = _badges(a), _metrics(a)
        when = a.date.astimezone(TZ).strftime("%d/%m %H:%M")
        stack_label = "Stack: " + ", ".join(a.stack) if a.stack else ""
        details = " · ".join(x for x in (a.source, when, metrics, stack_label) if x)
        excerpt = clean(a.detail)[:400]
        link_ok = a.link.startswith(("http://", "https://"))
        title_html = html.escape(clean(a.title))
        if link_ok:
            title_html = (f'<a href="{html.escape(a.link, quote=True)}" target="_blank" '
                          f'rel="noopener noreferrer">{title_html}</a>')
        also_html = ", ".join(
            f'<a href="{html.escape(link, quote=True)}" target="_blank" rel="noopener noreferrer">'
            f"{html.escape(src)}</a>"
            for src, link in a.also_covered if link.startswith(("http://", "https://")))
        blocks_html.append(
            '<div style="margin:0 0 16px;padding:12px;border-left:4px solid #c0392b;background:#fdf2f0">'
            f'<div style="font-size:16px;font-weight:bold">{html.escape(badges)} {title_html}</div>'
            f'<div style="font-size:12px;color:#555;margin-top:4px">{html.escape(details)}</div>'
            + (f'<div style="margin-top:6px;font-size:13px">{html.escape(excerpt)}</div>' if excerpt else "")
            + (f'<div style="margin-top:6px;font-size:12px">Also covered by: {also_html}</div>'
               if also_html else "")
            + "</div>")
        blocks_text.append(
            f"{badges} {clean(a.title)}\n  {details}\n  {a.link}"
            + (f"\n  {excerpt}" if excerpt else "")
            + (f"\n  Also covered by: {', '.join(f'{src} ({link})' for src, link in a.also_covered)}"
               if a.also_covered else ""))
    # Le seuil affiché doit refléter celui qui a réellement déclenché l'alerte.
    seuil = f"score ≥ {ALERT_THRESHOLD}"
    if any(a.stack for a in articles):
        seuil += f", or ≥ {ALERT_STACK_THRESHOLD} for your stack"
    footer = f"Immediate alert ({seuil}). The full report comes with the daily watch."
    if remaining:
        footer += f" {remaining} more alert(s) will follow in a later e-mail."
    signature = (
        '<div style="margin-top:20px;padding:10px;background:#f8f9fa;'
        'border-top:3px solid #d9534f;text-align:center">'
        '<p style="margin:0;font-size:14px;color:#333">Generated automatically by '
        '<b style="color:#d9534f;font-size:17px">SecDailyBrief</b></p></div>'
    )
    html_body = (
        '<div style="font-family:Arial,Helvetica,sans-serif;max-width:680px;margin:auto">'
        '<h2 style="color:#c0392b;margin:0 0 12px">🚨 Cyber security alert</h2>'
        + "".join(blocks_html)
        + f'<p style="font-size:12px;color:#777">{html.escape(footer)}</p>'
        + _partage_bloc_html(partage)
        + signature + "</div>")
    text_body = ("CYBER SECURITY ALERT\n\n" + "\n\n".join(blocks_text)
                 + f"\n\n{footer}\n\n" + "-" * 58 + "\nGenerated automatically by SecDailyBrief\n")
    text_body += _partage_bloc_texte(partage)
    return subject, html_body, text_body


def _orca_preuve_alerte(a: Article) -> str:
    """Ligne de provenance d'une alerte Orca : licence, genre, severite, confiance."""
    infos = a.orca
    return (f"Orca AI Incident Archive ({ORCA_LICENSE}) · {infos['kind']} · "
            f"severity {infos['severity']} · confidence {infos['confidence']} · "
            f"version {infos['version']} · commit {infos['commit'][:12]}")


def render_alert_orca(articles: list[Article], remaining: int) -> tuple[str, str, str]:
    """(sujet, html, texte) de l'alerte Orca.

    La gravite affichee est celle d'Orca (critical/high), jamais notre score : la fiche
    Orca n'est pas convertie en score de veille. Attribution CC BY 4.0 et lien vers la
    fiche epinglee au commit sont dans chaque bloc, comme dans le rapport quotidien.
    """
    def clean(txt: str) -> str:
        return " ".join(str(txt).split())

    subject = f"🧠 AI alert: {clean(articles[0].title)[:110]}"
    if len(articles) > 1:
        subject += f" (+{len(articles) - 1})"
    partage = construire_partage_alerte(articles, orca=True, raccourcir=RACCOURCIR_ALERTES)
    blocks_html, blocks_text = [], []
    for a in articles:
        infos = a.orca
        when = a.date.astimezone(TZ).strftime("%d/%m %H:%M")
        proof = f"{_orca_preuve_alerte(a)} · {when}"
        if a.atlas:
            proof += " · ATLAS " + ", ".join(
                f"{tid} {ATLAS_TECHNIQUES.get(tid, '')}".strip() for tid in a.atlas)
        excerpt = clean(a.detail)[:400]
        title_html = html.escape(clean(a.title))
        if a.link.startswith(("http://", "https://")):
            title_html = (f'<a href="{html.escape(a.link, quote=True)}" target="_blank" '
                          f'rel="noopener noreferrer">{title_html}</a>')
        sources = [s for s in infos.get("sources", [])[:5]
                   if isinstance(s, dict) and str(s.get("url", "")).startswith(("http://", "https://"))]
        sources_html = " · ".join(
            f'<a href="{html.escape(str(s["url"]), quote=True)}" target="_blank" '
            f'rel="noopener noreferrer">{html.escape(str(s.get("label") or s["url"]))}</a>'
            for s in sources)
        blocks_html.append(
            '<div style="margin:0 0 16px;padding:12px;border-left:4px solid #6f42c1;background:#f5f3ff">'
            f'<div style="font-size:16px;font-weight:bold">{html.escape(infos["severity"].upper())} '
            f"{title_html}</div>"
            f'<div style="font-size:12px;color:#555;margin-top:4px">{html.escape(proof)}</div>'
            + (f'<div style="margin-top:6px;font-size:13px">{html.escape(excerpt)}</div>' if excerpt else "")
            + (f'<div style="margin-top:6px;font-size:12px">Sources: {sources_html}</div>' if sources_html else "")
            + "</div>")
        blocks_text.append(
            f"{infos['severity'].upper()} {clean(a.title)}\n  {proof}\n  {a.link}"
            + (f"\n  {excerpt}" if excerpt else "")
            + ("\n  Sources: " + " · ".join(f'{s.get("label") or s["url"]} ({s["url"]})' for s in sources)
               if sources else ""))
    footer = ("AI alert — new Orca entry rated Critical or High (confidence A/B, undisputed, "
              "confirmed AI involvement). Orca's severity is not converted into a SecDailyBrief "
              "score. The full report comes with the daily watch.")
    if remaining:
        footer += f" {remaining} more AI alert(s) will follow in a later e-mail."
    signature = (
        '<div style="margin-top:20px;padding:10px;background:#f8f9fa;'
        'border-top:3px solid #6f42c1;text-align:center">'
        '<p style="margin:0;font-size:14px;color:#333">Generated automatically by '
        '<b style="color:#d9534f;font-size:17px">SecDailyBrief</b></p></div>'
    )
    html_body = (
        '<div style="font-family:Arial,Helvetica,sans-serif;max-width:680px;margin:auto">'
        '<h2 style="color:#6f42c1;margin:0 0 12px">🧠 AI security alert</h2>'
        + "".join(blocks_html)
        + f'<p style="font-size:12px;color:#777">{html.escape(footer)}</p>'
        + _partage_bloc_html(partage)
        + signature + "</div>")
    text_body = ("AI SECURITY ALERT\n\n" + "\n\n".join(blocks_text)
                 + f"\n\n{footer}\n\n" + "-" * 58 + "\nGenerated automatically by SecDailyBrief\n")
    text_body += _partage_bloc_texte(partage)
    return subject, html_body, text_body


def message_alerte_orca(articles: list[Article], reste: int = 0) -> str:
    """Même modèle court pour Orca, avec l'attribution CC BY explicite en pied."""
    affichees = articles[:3]
    lignes = ["🚨 New AI security alerts"]
    for article in affichees:
        lignes.append(f"- {resume_alerte_courte(article, kind='ai')}")
    surplus = max(0, len(articles) - len(affichees))
    if surplus:
        lignes.append(f"+{surplus} more on the page")
    if reste > 0:
        lignes.append(f"+{reste} more in the next alert")
    lignes.append(f"Details: {_url_alerte_courte(articles, kind='ai')}")
    lignes.append(f"Source: Orca AI Incident Archive ({ORCA_LICENSE})")
    return "\n".join(lignes)


def _message_alerte_bluesky_borne(entete: str, resumes: list[str], reste: int, url: str,
                                  attribution: str | None = None) -> str | None:
    """Message d'alerte Bluesky : mesure conservatrice, lignes retirees si besoin.

    Rend None si meme le minimum (entete, lien, attribution) depasse la limite ; l'appelant
    laisse alors le canal Bluesky echouer proprement sans couper le reste du run.
    """
    for nb in range(min(3, len(resumes)), -1, -1):
        surplus = len(resumes) - nb
        for avec_reste in ((True, False) if reste > 0 else (False,)):
            for avec_surplus in ((True, False) if surplus else (False,)):
                lignes = [entete]
                lignes.extend(f"- {resume}" for resume in resumes[:nb])
                if avec_surplus:
                    lignes.append(f"+{surplus} more on the page")
                if avec_reste:
                    lignes.append(f"+{reste} more in the next alert")
                lignes.append(f"Details: {url}")
                if attribution:
                    lignes.append(attribution)
                texte = "\n".join(lignes)
                if (_partage_longueur_bluesky(texte) <= PARTAGE_LIMITE_BLUESKY
                        and len(texte.encode("utf-8")) <= 3000):
                    return texte
    return None


def message_alerte_bluesky(articles: list[Article], reste: int = 0) -> str | None:
    """Modele d'alerte Bluesky : meme gabarit que X, borne a 300 graphemes."""
    return _message_alerte_bluesky_borne(
        ENTETE_ALERTES,
        [resume_alerte_courte(article) for article in articles],
        reste, _url_alerte_courte(articles, kind="cyber"))


def message_alerte_bluesky_orca(articles: list[Article], reste: int = 0) -> str | None:
    """Alerte IA Bluesky, avec l'attribution CC BY 4.0 conservee."""
    return _message_alerte_bluesky_borne(
        "🚨 New AI security alerts",
        [resume_alerte_courte(article, kind="ai") for article in articles],
        reste, _url_alerte_courte(articles, kind="ai"),
        attribution=f"Source: Orca AI Incident Archive ({ORCA_LICENSE})")


def main_alert() -> int:
    _evenement_debut("alert")
    code = 1
    try:
        with verrou_etat():
            code = _main_alert_sous_verrou()
    except VerrouIndisponible as exc:
        log.error("%s : cette alerte ne fait rien", exc)
        _etat_run("refused", "lock_unavailable")
    except EtatVerrouille:
        log.warning("Un autre moteur tient l'etat : cette alerte ne fait rien")
        code = 0
        _etat_run("noop", "already_running")
    except Exception as exc:  # noqa: BLE001 - l'événement doit exister même si le run casse
        _etat_run("refused", f"unexpected:{type(exc).__name__}")
        raise
    finally:
        _evenement_finaliser(code)
    return code


def _main_alert_sous_verrou() -> int:
    _initialiser_outcomes()
    charger_perimetre()
    canaux = _cibles_webhooks()
    utilisables = [cible for cible in canaux if _cible_utilisable(cible)]
    besoin_smtp = ALERT_MAIL or not utilisables
    config = validate_config(smtp_requis=besoin_smtp)
    previous, existed = load_alert_state()
    known = set(previous)
    since = datetime.now(timezone.utc) - timedelta(hours=ALERT_WINDOW_HOURS)
    session = create_session()
    demarrer_budget()
    sources = sources_alerte()
    results = collecter_apis(session, since, set())
    with ThreadPoolExecutor(max_workers=8) as pool:
        results += list(pool.map(lambda s: collect_source(s, since, set()), sources))

    results = dedupe_ransomware(results)
    errors = [err for _, err in results if err]
    groups, _ = group_articles(results)
    # Comme le rapport quotidien, la couverture se mesure sur les résultats bruts : un
    # article replié par la déduplication reste une source qui a parlé de la CVE.
    cve_sources: dict[str, set[str]] = {}
    for articles_bruts, _ in results:
        for a_brut in articles_bruts:
            for c_brut in a_brut.cves:
                cve_sources.setdefault(c_brut, set()).add(a_brut.source)
    enrich_with_mirage(groups, fetch_mirage_stats(session))
    enrich_with_circl(groups, fetch_circl_sightings(session))
    _enrichir_cvelistv5_si_actif(session, groups, cve_sources)
    # L'alerte tourne aussi toutes les heures : ses passages alimentent l'état des sources,
    # ce qui rend le compteur d'échecs consécutifs bien plus réactif que le seul run quotidien.
    _conn_etat = open_db()
    record_source_results(_conn_etat, SOURCE_RESULTS)
    record_source_runs(_conn_etat)
    if _conn_etat is not None:
        _conn_etat.close()
    # Le rapport quotidien enregistre ; ici on ne fait que lire le cache CVSS.
    candidates = preselect(groups, known)
    if candidates:
        conn = open_db()
        try:
            enrich(session, candidates, load_cvss_cache(conn), load_products(conn))
        except Exception as exc:  # noqa: BLE001 - sans EPSS/CVSS on garde le score de base
            log.warning("EPSS/CVSS enrichment skipped: %s", exc)
        finally:
            if conn is not None:
                conn.close()
        # Mêmes enrichissements et même ordre que le rapport quotidien avant de décider.
        apply_corroboration(candidates, cve_sources)
        # Meme ordre que le rapport : verification du registre, puis dossiers. Sans cela, cinq
        # redactions racontant le meme kit d'exploitation envoyaient cinq alertes.
        for etape in (lambda: verifier_fuites_hibp(session, candidates, reseau=False),
                      lambda: regrouper_dossiers(candidates)):
            try:
                etape()
            except Exception as exc:  # noqa: BLE001 - jamais bloquant pour l'alerte
                log.warning("Alert: enrichissement ignore (%s)", type(exc).__name__)
        try:
            enrichir_ssvc(session, candidates)
        except Exception as exc:  # noqa: BLE001 - enrichissement : jamais bloquant
            log.warning("SSVC : enrichissement ignore (%s)", exc)

    appliquer_score_fantome(candidates)
    majors = choose_alerts(candidates, known)
    log.info("Alert: %d candidate(s) examined, %d major(s) not yet reported (threshold %d)",
             sum(len(x) for x in candidates.values()), len(majors), ALERT_THRESHOLD)
    for a in majors:
        log.info("  major %2d [%s] %s", a.score, a.source, a.title[:90])

    # Alertes Orca : nouveautes critical/high selon la severite d'Orca, jamais notre score.
    # Etat propre (`orca_alertes.json`), distinct de l'etat du rapport quotidien.
    orca_alertes, orca_etat, orca_erreur = collecter_orca_alertes(session)
    if orca_erreur:
        errors.append(orca_erreur)
        log.warning("Orca alertes : %s", orca_erreur)
    if orca_etat is not None and orca_etat.get("initial"):
        save_orca_alert_state(orca_etat["vus"])
        log.info("Orca alerts bootstrap: %d qualifying record(s) remembered without sending",
                 len(orca_etat["vus"]))
        orca_alertes = []
    orca_alertes = orca_alertes or []
    log.info("Orca alert: %d new critical/high record(s)", len(orca_alertes))
    for a in orca_alertes:
        log.info("  orca-alert %s [%s] %s", a.orca["severity"], a.source, a.title[:90])

    if not existed:
        save_alert_state(previous, majors)
        log.info("Bootstrap: %d element(s) remembered without sending", len(majors))
        _etat_run("noop", "bootstrap")
        return 0
    livres_attente, restants_attente = _retenter_alertes_en_attente(
        config, canaux, utilisables)
    if not majors and not orca_alertes:
        # L'alerte n'interroge que `sources_alerte()` et les collecteurs, pas tous les flux.
        # Elle applique le même critère de dégradation que le rapport, avec son propre total :
        # un collecteur non configuré (VulnCheck sans jeton) ne fabrique pas une erreur, mais
        # toutes les sources réellement interrogées peuvent quand même avoir échoué.
        raison = degradation_reason(errors, total_sources=len(SOURCES_TENTEES))
        if raison:
            log.error("%s ; aucune alerte envoyée, le passage reste ouvert.", raison)
            _etat_run("degraded", raison)
            return 1
        if restants_attente:
            log.error("%d alerte(s) en attente n'ont toujours pas ete livrees", restants_attente)
            _etat_run("degraded", "pending_alert_delivery_failed")
            return 1
        if livres_attente:
            _etat_run("sent", "pending_delivered")
            return 0
        _etat_run("noop", "nothing_to_send")
        return 0
    to_send = majors[:ALERT_MAX]
    reste = len(majors) - len(to_send)
    orca_to_send = orca_alertes[:ALERT_MAX]
    orca_reste = len(orca_alertes) - len(orca_to_send)
    # Un courriel, et/ou des canaux de discussion. Si l'utilisateur a décoché le courriel
    # sans configurer de webhook, on garde le courriel : une alerte perdue serait pire.
    if not ALERT_MAIL and not utilisables:
        log.warning("Aucun canal actif : le courriel est utilise par defaut")
    courriel_envoye = False
    courriel_orca = False
    courrier_ordinaire: tuple[str, str, str] | None = None
    courrier_orca_payload: tuple[str, str, str] | None = None
    livraisons_courriel_ord: list[dict] = []
    livraisons_courriel_orca: list[dict] = []
    if besoin_smtp:
        assert config is not None
        if to_send:
            subject, html_body, text_body = render_alert(to_send, reste)
            courrier_ordinaire = (subject, html_body, text_body)
            avant = len(DELIVERY_RESULTS)
            try:
                send_email(config, subject, html_body, text_body)
                courriel_envoye = True
            except LivraisonIncertaine as exc:
                log.error("Alerte : %s ; le courriel n'est pas confirme", exc)
            except (OSError, smtplib.SMTPException) as exc:
                if not utilisables:
                    raise
                # Un SMTP casse ne doit pas empecher le webhook de livrer ; un bug de programmation,
                # lui, doit remonter : ce n'est pas une panne de livraison.
                log.error("Alerte : echec du courriel (%s), canaux de discussion tentes", exc)
            livraisons_courriel_ord = DELIVERY_RESULTS[avant:]
        if orca_to_send:
            subject, html_body, text_body = render_alert_orca(orca_to_send, orca_reste)
            courrier_orca_payload = (subject, html_body, text_body)
            avant = len(DELIVERY_RESULTS)
            try:
                send_email(config, subject, html_body, text_body)
                courriel_orca = True
            except LivraisonIncertaine as exc:
                log.error("Alerte Orca : %s ; le courriel n'est pas confirme", exc)
            except (OSError, smtplib.SMTPException) as exc:
                if not utilisables:
                    raise
                log.error("Alerte Orca : echec du courriel (%s), canaux de discussion tentes", exc)
            livraisons_courriel_orca = DELIVERY_RESULTS[avant:]
    publies_ordinaires = 0
    publies_orca = 0
    livraisons_webhook_ord: list[dict] = []
    livraisons_webhook_orca: list[dict] = []
    texte_webhook_ord: str | None = None
    texte_webhook_orca: str | None = None
    texte_bluesky_ord: str | None = None
    texte_bluesky_orca: str | None = None
    messages_telegram_ord: list[str] | None = None
    if not ALERT_MAIL and utilisables:
        _ajouter_livraison("email", "message", "skipped")
    if canaux:
        if to_send:
            texte_webhook_ord = message_alerte(to_send, reste)
            messages_telegram_ord = messages_alerte_telegram(to_send)
            texte_bluesky_ord = message_alerte_bluesky(to_send, reste)
            avant = len(DELIVERY_RESULTS)
            publies_ordinaires = poster_alertes(
                texte_webhook_ord, textes_telegram=messages_telegram_ord,
                texte_bluesky=texte_bluesky_ord)
            livraisons_webhook_ord = DELIVERY_RESULTS[avant:]
        if orca_to_send:
            texte_webhook_orca = message_alerte_orca(orca_to_send, orca_reste)
            texte_bluesky_orca = message_alerte_bluesky_orca(orca_to_send, orca_reste)
            avant = len(DELIVERY_RESULTS)
            publies_orca = poster_alertes(
                texte_webhook_orca, texte_bluesky=texte_bluesky_orca)
            livraisons_webhook_orca = DELIVERY_RESULTS[avant:]
    echec_ordinaire = bool(to_send) and not (courriel_envoye or publies_ordinaires > 0)
    echec_orca = bool(orca_to_send) and not (courriel_orca or publies_orca > 0)
    if echec_ordinaire:
        # Aucun canal n'a livre : memoriser l'alerte la perdrait pour de bon. Code 1 pour que
        # l'echec se voie, sans ecrire l'etat.
        log.error("Alerte non livree : aucun canal n'a repondu, etat non memorise")
    if echec_orca:
        log.error("Alerte Orca non livree : aucun canal n'a repondu, etat Orca non memorise")
    if to_send and not echec_ordinaire:
        # L'alerte est livree par au moins un canal : l'etat peut etre memorise.
        save_alert_state(previous, to_send)
        enregistrer_alertes_publiees(to_send, kind="cyber")
    if orca_to_send and not echec_orca:
        nouveaux = dict(orca_etat["anciens"]) if orca_etat is not None else {}
        for a in orca_to_send:
            nouveaux[a.orca["id"]] = a.orca["hash"]
        save_orca_alert_state(nouveaux)
        enregistrer_alertes_publiees(orca_to_send, kind="ai")
    if to_send and not echec_ordinaire:
        _mettre_echecs_partiels_en_attente(
            courrier_ordinaire, livraisons_courriel_ord,
            texte_webhook_ord, livraisons_webhook_ord, messages_telegram_ord,
            texte_bluesky_ord)
    if orca_to_send and not echec_orca:
        _mettre_echecs_partiels_en_attente(
            courrier_orca_payload, livraisons_courriel_orca,
            texte_webhook_orca, livraisons_webhook_orca,
            texte_bluesky=texte_bluesky_orca)
    if echec_ordinaire or echec_orca:
        _etat_run("refused", "no_channel_delivered")
        return 1
    etats = [d["etat"] for d in DELIVERY_RESULTS if d["objet"] == "message"]
    if "uncertain" in etats:
        _etat_run("uncertain", "channel_delivery_uncertain")
    elif "failed" in etats:
        _etat_run("degraded", "channel_delivery_partial")
    else:
        _etat_run("sent")
    return 0


def _main_vuldb_sous_verrou() -> int:
    """Sondage horaire dedie : remplit seulement le cache VulDB, sans aucun envoi."""
    if not VULDB_RSS_ENABLED:
        log.info("VulDB RSS desactive : aucun sondage")
        _etat_run("noop", "vuldb_disabled")
        return 0
    charger_perimetre()
    session = create_session()
    demarrer_budget()
    articles, erreur = collect_vuldb_critical(
        session, datetime.now(timezone.utc) - timedelta(hours=ALERT_WINDOW_HOURS), set())
    if erreur:
        log.error("Sondage VulDB en echec : %s", erreur)
        _etat_run("refused", "vuldb_source_error")
        return 1
    log.info("Sondage VulDB termine : %d article(s) dans la fenetre, cache a jour",
             len(articles))
    _etat_run("noop", "vuldb_polled")
    return 0


def main_vuldb() -> int:
    """Entree du mode ``--vuldb`` : lecture du RSS et memoire, jamais de courriel."""
    _evenement_debut("vuldb")
    code = 1
    try:
        with verrou_etat():
            code = _main_vuldb_sous_verrou()
    except VerrouIndisponible as exc:
        log.error("%s : ce sondage ne fait rien", exc)
        _etat_run("refused", "lock_unavailable")
    except EtatVerrouille:
        log.warning("Un autre moteur tient l'etat : ce sondage VulDB ne fait rien")
        code = 0
        _etat_run("noop", "already_running")
    except Exception as exc:  # noqa: BLE001 - l'evenement doit exister meme si le run casse
        _etat_run("refused", f"unexpected:{type(exc).__name__}")
        raise
    finally:
        _evenement_finaliser(code)
    return code


def _jours_essai_edgar(arguments: list[str]) -> int:
    """Nombre de jours demandé après ``--essai-edgar``, ou la fenêtre par défaut.

    L'option est nue (`--essai-edgar`) ou suivie d'un entier. Un argument qui n'est pas un
    entier est refusé plutôt qu'ignoré : un essai qui lit silencieusement une autre fenêtre
    que celle demandée ferait douter du moteur, pas de la ligne de commande.
    """
    if "--essai-edgar" not in arguments:
        return EDGAR_DAYS
    reste = arguments[arguments.index("--essai-edgar") + 1:]
    if not reste:
        return EDGAR_DAYS
    try:
        jours = int(reste[0])
    except ValueError:
        raise SystemExit("--essai-edgar attend un nombre de jours, par exemple : "
                         "--essai-edgar 7") from None
    if not 1 <= jours <= 365:
        raise SystemExit("--essai-edgar attend un nombre de jours entre 1 et 365")
    return jours


def main_essai_edgar(jours: int | None = None,
                     session: requests.Session | None = None) -> int:
    """Entrée du mode ``--essai-edgar`` : le collecteur SEC seul, sans rien écrire.

    Mesure un doute précis — « la source EDGAR répond-elle, avec cet agent ? » — sans
    configuration SMTP, sans base, sans verrou et sans toucher à l'état : c'est une lecture,
    pas un passage de veille. Le plancher `EDGAR_DAYS` s'applique comme ailleurs : un essai
    ne ment pas sur la fenêtre qu'un vrai passage lirait.
    """
    fenetre = EDGAR_DAYS if jours is None else jours
    maintenant = datetime.now(timezone.utc)
    depuis = maintenant - timedelta(days=fenetre)
    # L'adresse de contact est une donnée personnelle : elle n'est pas imprimée, seule sa
    # présence est dite. Un essai lancé depuis la CI écrirait sinon l'adresse dans un journal
    # public, alors que l'en-tête HTTP, lui, ne sort que vers la SEC.
    if agent_declare() is None:
        print("agent déclaré  : aucun contact (EMAIL_USER absent) — repli sur le lecteur de flux")
    else:
        print(f"agent déclaré  : {AGENT_PRODUIT}/{AGENT_DECLARE_VERSION} (contact déclaré : oui)")
    print(f"fenêtre        : {depuis:%Y-%m-%d} → {maintenant:%Y-%m-%d} ({fenetre} j)")
    articles, erreur = collect_edgar_item_105(session or create_session(), depuis)
    print(f"erreur         : {erreur or 'aucune'}")
    print(f"dépôts retenus : {len(articles)}")
    for article in articles:
        print(f"  · {article.date:%Y-%m-%d} — {article.title}")
        print(f"    {article.link}")
    return 0 if erreur is None else 1


if __name__ == "__main__":
    if "--check-feeds" in sys.argv:
        sys.exit(check_feeds())
    if "--check-links" in sys.argv or "--check-country-links" in sys.argv:
        sys.exit(check_country_links())
    if "--vuldb" in sys.argv[1:]:
        sys.exit(main_vuldb())
    if "--essai-edgar" in sys.argv[1:]:
        sys.exit(main_essai_edgar(_jours_essai_edgar(sys.argv[1:])))
    if PREVIEW:
        # La copie jetable doit exister avant l'ouverture de la base : main() la lit d'entrée.
        with _preview_state():
            sys.exit(main())
    sys.exit(main_alert() if ALERT_MODE else main())
