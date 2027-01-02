# National CERT sources

Which national CERT each country is covered by, and why some are missing.

**CERT Santé (FR) is temporarily disabled since 18 December 2026.** Its portal moved from
`cyberveille.esante.gouv.fr` to `esante.gouv.fr` on 17 December. The dedicated official RSS
at `https://esante.gouv.fr/rss-alertes-vulnerabilites.xml` currently returns HTTP 200 with an
Incapsula anti-bot HTML page for non-browser clients, not XML. The source stays catalogued
with `"disabled": true` and is skipped by the report, alert mode, feed checker and silence
detection; remove that flag when the ANS feed is readable again.

**NÚKIB – Portail (Tchéquie) is catalogued in offline observation only since 21 December
2026.** Its official RSS (`https://portal.nukib.gov.cz/rss.xml`) mixes alerts, analyses and
news without a category filter our title-based rules can apply cleanly, and no redistribution
licence is established. It therefore carries both `"disabled": true` and `"observation": true`
and is skipped by every collection path. `tests/fixtures/nukib_portal.xml` exercises the
parser offline; do not remove `disabled` until redistribution rights are clarified and the
mixed feed has an explicit, tested filtering rule.

**Zataz is active again since 23 December 2026.** Its official feed
`https://www.zataz.com/feed/` is reachable again: HTTP 200, `application/rss+xml; charset=UTF-8`,
valid RSS XML, without any Cloudflare challenge (`Cf-Mitigated` absent), tested both with the
engine's browser user agent and its feed-reader fallback. The `disabled` flag was removed.
The feed still had 10 items, the newest published on 22 December at 00:07 UTC and the
`lastBuildDate` at 22 December 00:12 UTC, so that item is outside the 27 h daily window and
the re-enable does not replay a backlog. FrenchBreaches keeps its main official feed and its
official fallback on the same domain (`https://frenchbreaches.com/blog/feed.xml`), because
Cloudflare still challenged that other site intermittently on 21–22 December.

The catalogue holds **214 sources** (193 RSS feeds and 21 API collectors). A fully configured
run attempts **212** of them (191 RSS feeds and 21 API collectors); with the optional VulDB
RSS monitor left off it is 211, and 207 without any of the optional credentials. Without `RANSOMWARE_API_KEY` the PRO TAXII
collector is idle; without `VULNCHECK_API_KEY` the VulnCheck collector is idle; without
`ABUSECH_AUTH_KEY` the MalwareBazaar collector is idle; without `OTX_API_KEY` the AlienVault
OTX collector is idle; without the optional `VULDB_RSS_ENABLED` switch the VulDB collector is idle. None is attempted or counted in the report denominator. Historical rows and weights are kept.

### Secondary claim sources (22 December 2026)

Two free services join the low-weight claim sources, as unverified allegations to corroborate,
never as confirmed victims or primary vulnerability authorities:

- **Ransomfeed.it** — public REST API, no key: `https://api.ransomfeed.it/offset/200`
  (HTTP 200 JSON, up to 200 recent records; victim, group, country, sector, date, id).
  `collect_ransomfeed` reads it with the engine's public GET and bounded JSON reader, keeps
  only records inside the run window, caps every text field, and links back to
  `https://ransomfeed.it/#claim-<id>`. It is an alias to check, not proof of compromise.
- **ThreatCluster** — public RSS feed, no key:
  `https://threatcluster.io/dark-web/feed.xml` (RSS 2.0, 50 entries; "Victim — claimed by
  group", country and sector in the summary). It is a normal RSS source in the DARKWEB
  category. Both have source weight **1**, their attacker-controlled wording never builds
  a score (no stack/CVE/TTP derived), and both are **excluded from automatic alert
  selection** (`SOURCES_REVENDICATION_SEULES`): they feed the daily corroboration view,
  never an alert on their own, even if another stage would add bonuses.

### Optional abuse.ch MalwareBazaar metadata source (23 December 2026)

`collect_malwarebazaar` is registered in `EXTRA_SOURCE_NAMES` / `COLLECTEURS` and
`SOURCE_WEIGHTS`. It is active only when `ABUSECH_AUTH_KEY` is supplied
through the app's encrypted secret store and the runner's standard-input secrets pipe;
without it the collector is not attempted or counted as a failure. It POSTs form data
`query=recent_detections&hours=168` to `https://mb-api.abuse.ch/api/v1/`, with the key in
the HTTP `Auth-Key` header, TLS verification kept on, `allow_redirects=False`, explicit
HTTP 200 requirement, the engine timeout and the bounded JSON reader (8 MB, 10 000
records maximum). It reads metadata only: no upload, no sample download, no payload.

**Family rollup rather than per-sample noise.** The real preview of 23 December received
627 detections in 29 h and produced 627 near-identical articles, saturating the 1 000-item
report cap and pushing out other sources. The collector now keeps distinct valid SHA-256
records in the 168 h API window, counts the last **24 h** per **case-insensitive signature**
(most frequent original spelling is displayed), and counts the previous 144 h (6 days) as
a per-family baseline. It emits **one article per family** (52 families on the measured
data instead of 627 sample rows), sorted by score, then sample count, then latest sample.
The numeric `Article.volume` keeps this cardinality tie-breaker through `apply_corroboration`
and `choose_alerts`, so an older but much larger family is not pushed behind a smaller one
at the same score when the alert cap chooses the top entries.
The detail gives distinct samples, distinct contributor file names, newest hash, prior
6-day daily average and current volume ratio (or "new family this week"). File names and
signatures are bounded contributor text: they never create stack, CVE, TTP or text signals.
The only contributor-derived score term is file-name diversity, capped at `min(2, distinct_names // 50)`; it is zero below 50 distinct hashes and cannot open the alert threshold by itself.
For a family with one recent sample the title/link retain the per-sample form; multi-sample
families use the public `https://bazaar.abuse.ch/browse/signature/<casefolded name>/` page.
The path is the canonical casefolded family key (not the fluctuating majority spelling), so
a spelling-case change cannot create a new alert key. The link gets
`#secdailybrief-<ISO date>` in daily reports and `#secdailybrief-<ISO week>` in alert mode,
so an already-sent mass alert is not repeated hourly nor next day within the week.
A valid hash containing the token is discarded; the token is masked before truncation and
in every title/detail; query_status errors are allowlisted and the body is never copied.

**When it may alert — numeric mass-impact proxy.** A family with fewer than 50 distinct
labelled samples in 24 h has `min(ALERT_THRESHOLD - 1, 2 + count // 4)` (at most 13, below
the alert floor). At **50 or more** it scores
`ALERT_THRESHOLD + min(10, (count - 50) // 20) + min(2, distinct_names // 50)` and becomes
eligible for the normal alert selection. On the measured 24 h data (590 detections):
Mirai 283 samples/191 file names => score 26 and FunStealer 86 => score 16 were selected;
Prometei 44 => score 13, Foxveil 23 => score 7 stayed below. Eligibility is computed only from distinct hashes (≥50 in 24 h); no family reputation,
spelling, filename text or other wording can open it. The score adds the bounded +0..2
file-name diversity bonus (50 samples/one name => 14; 50 samples/50 names => 15). This is
explicitly a **broad-distribution proxy**, not a count of infected people or proof of
compromise; the article detail says so. Accepted limitations: one hash redistributed
massively counts once; repeated submissions by the same researcher can inflate a count; a
persistent family such as Mirai may re-alert weekly while it stays above the threshold.
Those are reasons to treat an alert as a signal to investigate, never as an infection tally. The alert message therefore reads for
example `MalwareBazaar: Mass, distribution, FunStealer, 86, samples` and one link points
to the day's alert page.

The app has **one shared abuse.ch secret field** `abusech_auth_key`, forwarded as
`ABUSECH_AUTH_KEY`. The same personal Auth-Key is valid for all four abuse.ch programmes
(MalwareBazaar, ThreatFox, URLhaus and YARAify); only MalwareBazaar has an active collector
in this pass, the others stay reserved. Existing installations that stored the former four
per-service names are migrated on read: the first non-empty former value (MalwareBazaar
order) becomes the shared key, legacy names are removed and a warning is logged if former
values disagreed (never the values themselves). The app persists the normalized encrypted
store on startup; scheduled CLI loads normalize in memory too.

### Optional AlienVault OTX community pulses (23 December 2026)

`collect_otx_pulses` is registered in `EXTRA_SOURCE_NAMES` / `COLLECTEURS` / `SOURCE_WEIGHTS`
(weight **1**). It is active only with the optional free `OTX_API_KEY`, stored by the app in its
encrypted secret store and passed through the engine secrets pipe. It calls only
`GET https://otx.alienvault.com/api/v1/pulses/activity` through `_get_publique`
(HTTPS required, DNS pinning and public-host policy), with the key only in the
`X-OTX-API-KEY` header and never in the URL. Redirects are returned un-followed and treated
as an HTTP error, so the custom secret header cannot travel to a redirect target. HTTP must
be 200; the response body is read as a bounded stream of **2,000,000 bytes maximum**. The
measured real response of 23 December 2026 was **6 pulses modified in 24 h for 36,280 bytes**
with `limit=20`; the ceiling is 55 times that measurement. One page only: `limit=20`,
`page=1`, `modified_since=<run window start UTC>`. No subscription is needed and there is no
pagination.

Only explicit `public` pulses with `TLP` or `tlp` equal to `white`/`clear`, a 24-hex pulse
id and a parsable recent `modified` timestamp are retained. A valid recent pulse produces
**one article per pulse**, not one per indicator: title (300 chars), author (80), description
(600) and up to five claimed malware-family names (80 each) are plain text sanitized,
HTML-stripped, bounded, and the secret is masked before truncation. The detail says
"unverified, not proof of compromise" and gives only the number of returned indicators
(and whether OTX marks them truncated); indicator values, references and tags are not copied
into structured Article fields. None of this attacker-controlled / community text becomes a
CVE, TTP, actor, stack, country or text score signal. Score is fixed at 1, so OTX falls far
below the alert floor; it is additionally listed in `SOURCES_SANS_ALERTE_SEULE`, which keeps
it out of `preselect` and `choose_alerts` even if a later enrichment added bonuses. It is
shown in the daily report's Threat Intelligence category only. `seen` links are respected;
the link is `https://otx.alienvault.com/pulse/<id>`. Invalid fields, old/future pulses,
non-public/restricted TLP entries and repeats are skipped. Failure paths expose only a short
reason (`HTTP n`, `flux illisible`...) and never the key.

### Optional VulDB recent critical CVEs, hourly RSS cache (23 December 2026)

`collect_vuldb_critical` is registered in `EXTRA_SOURCE_NAMES` / `COLLECTEURS` /
`SOURCE_WEIGHTS` with source **VulDB (CC BY-NC-SA 4.0)**, weight **1**. It is off by default;
only the app setting `vuldb_rss` forwarded as `VULDB_RSS_ENABLED=1` enables it and no
request is made without that switch. No API key or credits are used. It GETs
`https://vuldb.com/rss/recent` through `_get_publique` (HTTPS, DNS pinning), with the honest
`FEED_READER_UA`, into a bounded stream capped at `VULDB_MAX_RESPONSE = 524 288` bytes. The
measured public feed on 23 December 2026 was 131 846 bytes for 100 entries over 1 h 28,
33 of them `Risk: critical`, all `Exploit: No`, 94 `Remote: Yes`; there is no CVSS in this
RSS summary. The feed is capped at 100 entries, so it only covers roughly 1–2 hours.

Only entries with the RSS tag **`Risk: critical`** (case-insensitive) plus a valid CVE, a
recent publication date and an exact official link `https://vuldb.com/vuln/<digits>` are
kept. Summary HTML is stripped and bounded to 700 characters; title 300. Each qualifying CVE
is cached in `vuldb_seen.json` (version 1, max 4 000 entries, 72 h retention) by
`_lire_etat_vuldb` / `_write_json_atomic`; a corrupt state is replaced without killing the
run. The daily run returns cached entries in its 27 h window not already in the report
`seen` links. The hourly alert pass still polls and refreshes the cache but returns only
new entries of that pass. If the feed fails, the daily pass still rereads the existing
cache and renders the error in the banner; the alert pass returns no cached articles during
that failure. Preview copies `vuldb_seen.json` with the other state files. Articles are
built with base weight 1 and no text signals; later normal enrichment, corroboration or
SSVC can add bonuses like any CVE. `SOURCES_SANS_ALERTE_SEULE` includes VulDB, so this
source never triggers an alert alone even with those bonuses. Its CVE identifiers can still
contribute to normal corroboration of other sources. With `VULDB_STACK_ONLY=1` (the default
in the engine and the app) only cached entries matching the
configured stack are returned; all critical entries remain cached so switching the filter
later loses nothing. `group_articles` processes excluded sources in a stable second pass,
so a VulDB article never evicts the NVD/EUVD/RSS representative of the same CVE. Its state
file is ignored by Git, denied by the guard policy and transported by both state scripts.

Attribution and licence: the source name itself is **VulDB (CC BY-NC-SA 4.0)**, visible in
HTML and text reports, and the article link points at its `vuldb.com/vuln/...` page. This
is a non-commercial share-alike feed: do not present it as commercial content and preserve
the attribution when sharing. The feed's own copyright notice is `(c) 1997-2026 by
vuldb.com`; VulDB's documentation lists free RSS as the summary feed under CC BY-NC-SA 4.0.
The app checkbox defaults off, stack filter on; no API key, no paid plan, no scraping beyond
the single RSS URL. The page does not include a VulDB-specific icon or republish full entries
beyond what the report already shows. Known limit: the RSS does not announce updates to an
existing VulDB entry, and a newly published critical CVE that rotates out of the 100-entry
window before the first poll cannot be recovered except via another source.

## Orca AI Incident Archive (report only, not in the source counter)

Since 18 December 2026 the daily report also reads the public
`Continuum-AI-Corp/Orca-AI-Incident-Archive` dataset (CC BY 4.0). The GitHub `main` SHA is
resolved first and `dist/incidents.json` is then fetched at that exact SHA. The source is not
in the report's source counter and never enters alert mode. Only `incident`/`vulnerability` records
with confidence A/B, not disputed and `ai_involvement: confirmed` are eligible; Orca's
editorial severity is shown as provenance, never converted to our score. State is kept by
record id and content hash in `orca_state.json`; a first run bootstraps without flooding, and
only newly shown records advance the state after a successful delivery. Each rendered item
links back to its Orca page at the pinned SHA and reproduces its original sources.

The rule is simple: a source is collected only if it publishes **advisory-grade content** as
a feed: products, CVE identifiers, fixes. Press releases, event announcements and awareness
campaigns are not collected, however official they are: in a daily brief they read as noise
next to the vulnerability of the day.

Verified on 2026-11-25 by requesting each URL, checking the content type, and parsing the
body as RSS or Atom. A feed that answers but yields no entries is treated as dead.

## Reference data, which is not a feed

Everything above is a *feed*: someone writes a headline, and we link to it. A second category is
consumed by the engine and was never described here, because the rule at the top of this page only
covers advisory feeds: the **reference datasets**. They have no headline, no author and no
publication rhythm; they are lookup tables, and they carry their own terms.

| Dataset | Used for | Terms |
|---|---|---|
| **CISA KEV** | exploited-in-the-wild flag, remediation deadline | US Government work, public domain |
| **NVD** | CVSS, product, vendor | US Government work, public domain |
| **GitHub Advisory Database** | advisories for open-source components | CC BY 4.0 |
| **Patchstack** (CNA records) | WordPress plugin/theme advisories, read through GitHub Advisory and attributed by CVE assigner | [Patchstack site terms](https://patchstack.com/terms-of-service/); API access is paid, no key used here |
| **CVE List V5** (`cvelistV5`) | CVE records the day they are published, with their `affected` products | [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse) |
| **CVE List — new records stream** | every new CVE, read from the `cvelistV5` repository commits (not only those with a GHSA) | [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse) |
| **EPSS** (FIRST) | exploitation probability | to confirm before redistribution |
| **EUVD** (ENISA) | European vulnerability database | to confirm before redistribution |
| **VulnCheck KEV** | exploited-in-the-wild, earlier and broader than CISA KEV | free, attribution to VulnCheck required |
| **Vulnerability-Lookup sightings** (CIRCL) | exploitation and public PoC evidence per CVE, with source and date | public API, no key |

### CVE List (cvelistV5) as a source, 2 January 2027

Measured with CVE-2026-103616 (Bouncy Castle BC-JAVA, CVSS 4.6, published 08:11:24Z): the
record was **absent** from GitHub Advisory (`?cve_id=` returns nothing), **not yet ingested**
by NVD (the index answers `totalResults: 1` with an empty `vulnerabilities` list), and **absent
from the CIRCL mirror** six pages deep, although its siblings 103614 and 103617 were there. Only
the CVE List had it, four minutes after publication, in the `cvelistV5` commit `f668a391`
(`cves/2026/103xxx/CVE-2026-103616.json`). A Telegram channel that alerted on it reproduces the
record word for word: same 08:11 UTC timestamp, same CVSS v4.0 vector, same two references.

The stream is cheap but large: 104 commits in 27 h (~1 every 16 minutes), 269 new CVEs and 104
updates, about 477 requests per day. Unfiltered, it would add 269 records a day to a report of
roughly five hundred articles. Hence **entry filtering**, in this order:

- **CVSS ≥ 7.0** (`CVE_LIST_CVSS_MIN_X10`, default 70). Measured on 63 records that day: 35 %
  of new CVEs are 7 or above (~94 a day), 60 % are 6 or above (~162), 89 % are 4 or above.
- **detected stack** (`detect_stack`, same code as the rest of the engine);
- **watched keyword** (`CVE_LIST_MOTS_CLES`, overridable): the project perimeter (Fortinet,
  WordPress and other CMS), the platform layer (openssl, tomcat, spring, log4j, keycloak,
  kubernetes, docker, vmware), the tracked editors (citrix, ivanti, veeam, exchange, gitlab,
  jenkins, atlassian), the personal stack, and `bouncy castle` — the case that motivated the
  source, which no CVSS floor would have caught at 4.6.

State is `cve_list_state.json` (head commit + up to 5 000 remembered CVEs, saved with the run
state). The first pass **bootstraps**: it stores the head and publishes nothing. Then each pass
reads only the commits after that head — measured on the 07:30→09:15 window, 9 commits and
16 retained CVEs — and if a cap truncates the work, the state rolls back to the parent of the
oldest commit read, so nothing is skipped in silence. Weight 2, like a reference source; with
CVSS ≥ 9 plus the critical bonus the ceiling is 13, under the alert threshold of 14, so this
source can never page on its own. It is declared **last** in `COLLECTEURS`: its link is
`cve.org`, and an article whose CVEs are already known folds into the earlier, stronger one as
corroboration.

### Patchstack (CNA), 2 January 2027

The database at `https://patchstack.com/database` has no free machine-readable access, measured
that day: `GET /database/api/v2/latest` answers `401 {"message":"Unauthorized"}` without a
`PSKey` header, `/database/` is rendered by JavaScript with no advisory link in the HTML,
`/database/feed/` and `/database/rss/` return an HTML page rather than a feed, and
`robots.txt` disallows `/api/`. The Threat Intelligence API is quoted on request; the App API
belongs to the Professional/Enterprise plans and drives their app, not the database.

Patchstack is nevertheless a CNA, so its advisories carry a CVE, are republished by the GitHub
Advisory Database, and cite `patchstack.com/database` in their references. The collector
therefore reads **the same Advisory pages** (memoised in `_GHSA_MEMO`, so it costs no extra
request and no extra quota — verified: the second source adds zero HTTP calls) and keeps only
advisories whose references cite Patchstack **and** whose CVE record confirms
`assignerShortName == "Patchstack"` through the CVE Services API. A failed confirmation leaves
the advisory to GitHub Advisory, which delivers it under the same link: nothing is lost, only
the attribution waits for the next pass. Verifications are capped at `PATCHSTACK_CNA_MAX`
(20 per pass) and remembered in `patchstack_cache.json`, saved with the run state.

The source runs **before** GitHub Advisory in `COLLECTEURS`: on an identical link
`group_articles` keeps the first arrival, so the Patchstack advisory becomes the representative
and its GitHub copy stands as corroboration. Weight 3, like GitHub Advisory. Measured on
2 January 2027: 242 advisories read over three days, one Patchstack-attributed
(CVE-2026-109880, Elementor CSRF, score 10).

**[VulnCheck KEV](https://www.vulncheck.com/kev) <!-- statut: accepte -->** is the seventh: a
Community catalogue of exploited vulnerabilities, broader than CISA's (6 353 entries on
12 December 2026) and earlier (CVE-2026-140097 was listed on 1 December; CISA added it on the
11th). The Community tier is free; the API needs a token from console.vulncheck.com, stored like
the other API keys, and the terms ask for prominent attribution to VulnCheck. The collector keeps
two signals only — observed by the canaries, or known ransomware use — and drops what CISA already
lists, so the report gains the early warning without a second copy of the same catalogue.
Since 21 December 2026 the collector also requires the API's `data[0].sha256` (measured that
day: a 64-character hexadecimal string in the 200 response) before it downloads the archive,
then compares the digest in constant time. A missing or malformed digest is a visible source
error, never an unverified catalogue.

The CVE Program Terms of Use are precise rather than vague: they grant a perpetual, worldwide,
royalty-free, irrevocable licence to reproduce, prepare derivative works of, and distribute the
CVE List, **provided every copy reproduces MITRE's copyright designation and the licence itself**.
That is permissive enough for this project, and it is the only one that specifies a notice to
reproduce verbatim; VulnCheck asks for attribution, which is why each item names it.

Consequences for the code, when the CVE collector is written:

- the report footer carries `CVE® is a registered trademark of The MITRE Corporation. Records used
  under the CVE Program Terms of Use.`;
- the same notice appears in the README, so a copy of the report is never handed over without it;
- the two "to confirm" rows are checked before any of their data is redistributed, not merely read
  for ranking.

This section does not change the rule at the top of the page. It names the second category, so the
next person does not have to rediscover that a lookup table is not a feed.

## Collected advisory feeds

| Country | Authority | Feed | Title language |
|---|---|---|---|
| AT | CERT.at | `https://cert.at/cert-at.de.warnings.rss_2.0.xml` | German |
| BE | CCB | `https://ccb.belgium.be/advisories.xml` | English |
| BE | Safeonweb | `https://safeonweb.be/fr/rss` | French |
| CZ | NÚKIB – Portail — **offline observation, disabled 21 Dec 2026** | `https://portal.nukib.gov.cz/rss.xml` | Mixed alerts, analyses and news; rights not established |
| DE | BSI CERT-Bund | `https://wid.cert-bund.de/content/public/securityAdvisory/rss` | German |
| ES | INCIBE-CERT | `https://www.incibe.es/en/incibe-cert/alerta-temprana/avisos/feed` | Spanish titles, English title inside the description |
| EU | CERT-EU | `https://cert.europa.eu/publications/security-advisories-rss` | English |
| FI | NCSC-FI | `https://www.kyberturvallisuuskeskus.fi/feed/rss/en` | English |
| FR | CERT-FR | `https://cert.cyber.gouv.fr/feed/` | French |
| FR | CERT-FR SCADA (ICS) | `https://cert.cyber.gouv.fr/feed/scada/` | French, translated |
| FR | CERT Santé (health sector) — **temporarily disabled 18 Dec 2026** | `https://esante.gouv.fr/rss-alertes-vulnerabilites.xml` | Product and CVE, language-neutral |
| GB | NCSC UK | `https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml` | English |
| HR | CERT.hr | `https://www.cert.hr/feed/` | Croatian |
| HU | NKI | `https://nki.gov.hu/feed/riasztasok/` | Hungarian |
| IE | NCSC Ireland | `https://www.ncsc.gov.ie/news/alerts.rss` | English |
| IT | CSIRT Italia (ACN) | `https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192` | Italian |
| LU | CIRCL | `https://www.circl.lu/rss.xml` | English |
| NL | NCSC-NL | `https://advisories.ncsc.nl/rss/advisories` | Dutch |
| NO | NSM | `https://nsm.no/rss/sarbarhetsvarsler-fra-nsm/` | Norwegian |
| PL | CERT Polska | `https://cert.pl/rss.xml` | Polish |
| RO | DNSC | `https://dnsc.ro/feed` | Romanian |
| SE | CERT-SE | `https://www.cert.se/feed` | Swedish |
| SI | SI-CERT | `https://www.cert.si/feed/` | Slovenian |
| SK | SK-CERT | `https://www.sk-cert.sk/index.html%3Ffeed=rss` | Slovak |
CERT Santé is the one sectoral CERT in the list, next to the national ones: it publishes the
French health sector's advisories. It passes the same rule — every entry carries a product, a
CVE and a fix — and it fills the health angle the engine's own source comments list as missing.
Its headings are `Product - CVE`, so no translation table applies. Added on 29 November 2026:
105 entries in the feed, 30 in the last thirty days, all with a CVE.

Non-English titles are translated by the phrase tables in `_TRADUCTIONS`, applied per source
through the `translate` key. Those tables were written from real titles pulled from each feed,
never from guessed vocabulary, because a wrong substitution would corrupt a product name.

Hungarian does not fit that model: the product sits in the middle of the sentence
("Riasztás az NGINX kritikus sérülékenységeiről"), so no word substitution can reorder it.
Hungarian titles are therefore rewritten through the `_MOTIFS` patterns, which capture the
product and place it into an English template. Because NKI also publishes awareness campaigns
and phishing notices, the source declares `require: "sérülékenység"`: an item is kept only if
its title mentions a vulnerability. On the feed as measured, that keeps seventeen of twenty
entries and translates all seventeen.

The Romanian DNSC feed mixes vulnerability alerts with press releases and a weekly news
roundup; `require: "ALERTĂ"` keeps the five alerts of a ten-entry feed and drops the rest.
Titles are rewritten by patterns (« ALERTĂ: Vulnerabilitate critică la nivelul VMware » →
« Alert: critical vulnerability in VMware »), and whitespace is normalised first because the
feed sometimes writes a double space inside the formula.

Two peculiarities of the Slovak SK-CERT feed are worth recording, because both would have
silently emptied the source. Its address only works URL-encoded: `/index.html%3Ffeed=rss`,
with `%3F` in place of `?`; the plain form answers 404. And its entries carry **no date at
all**, which the collector treats as "skip"; the source therefore declares `sans_date: true`
and is dated on arrival. Deduplication by link prevents the same entries from being published
twice, and the feed holds only ten of them.

CERT-FR publishes one combined feed (`/feed/`) whose content is identical to the advisories
feed (`/avis/feed/`). Only the combined one is declared: keeping both fetched the same forty
items twice per run. Of the two separate alert feeds, `/alert/feed/` returns zero entries and
`/alerte/feed/` has not been updated since 2024.

The ICS feed (`/feed/scada/`) is declared separately. Only one advisory in ten overlaps the
combined feed over sixty days, and it carries vendors CISA ICS does not always cover (Moxa,
Belden, macmon) as well as the Siemens and Schneider advisories the American feed already
publishes. Its titles follow the same French formula as the combined feed, so it uses the same
translation table.

## Vendors and distributions

The table above covers national authorities. Two distribution feeds were added in November
2026, because a server fleet is more often affected by its package manager than by a national
alert:

| Distributor | Endpoint | Format |
|---|---|---|
| Ubuntu | `https://ubuntu.com/security/notices/rss.xml` | RSS, USN identifiers |
| Red Hat | `https://access.redhat.com/hydra/rest/securitydata/cve.json` | JSON API, one record per CVE |

Ubuntu publishes an RSS feed and is declared like any other source. Red Hat publishes no feed:
the engine queries its security data API with `after=<yesterday>`, then filters again on the
exact publication timestamp, because `after` works at day granularity. The 27-hour window
measured held twenty-two CVEs, each with its severity and CVSS score.

Debian was checked as well and left out: its security tracker publishes no feed, and the bulk
JSON is 90 MB per fetch.

## Cloud providers

[Google Cloud](https://docs.cloud.google.com/support/bulletins) publishes its security bulletins
as an Atom feed (98 KB, thirty entries, security only). It cannot be declared as an RSS source:
every entry carries the feed's rebuild time as `<updated>`, the title is a bulletin identifier
(`GCP-2026-091`), and the real `Published:` date, the severity and the CVEs live in the HTML; the
links are anchors on a single page. `collect_gcp` therefore reads the HTML, keeps the anchor in the
link — two bulletins, two seen keys — dates each article from its own `Published:`, records the
source freshness from the same date (otherwise the source would look fresh every day, including
the day Google stops publishing), scores it with the source weight, and declares it in the four
places the completeness test enforces.

The GitHub Advisory collector runs a second, dedicated query for `type=malware`: those
advisories carry no CVE and drop out of the 100 most recent as soon as a CVE wave arrives, so the
malicious-package coverage was best-effort. A failure of that second query does not lose the
first — the source stays green, and the warning goes to the log.

## Official incident disclosures (29 December 2026)

The alert mode now also reads five official security feeds — **Google Security Blog**,
**Microsoft Security**, **AWS Security Blog**, **Apple Security Research** and **OpenAI
News** (`https://openai.com/news/rss.xml`, added to the catalogue for this channel; the
feed also remains available to the daily report with the relevance filter and a 20-item
cap) — plus SEC EDGAR for the **Form 8-K Item 1.05** disclosure, read from EDGAR's
full-text search rather than from `getcurrent`:

```
https://efts.sec.gov/LATEST/search-index?q=%22Item%201.05%22&forms=8-K
  &dateRange=custom&startdt=<first day>&enddt=<today>
```

`getcurrent` returns only the most recent filings, not a period: 100 entries covered
**1 h 28** on 1 January 2027 (31 December 2026, 16:00:18 to 17:28:55 −05:00), so a daily
pass never saw an Item 1.05 filed outside that hour and nothing in the report said so.
The search covers a date range and returns the filings of the period: 39 filings cite
`Item 1.05` over the whole of 2026, and the December ones — Alphabet Inc. (29/12),
AGCO CORP (07/12), International Bancshares (08/12) — are exactly what the collector now
reports. Each result carries an `items` list, so a deposit is kept only when it declares
`1.05`: Soluna Holdings (17/12: items 1.01, 3.02, 8.01, 9.01) came back only because an
exhibit mentions the item, and is dropped. The reported link is the filing's primary
document under `https://www.sec.gov/Archives/edgar/data/<cik>/<accession>/<file>`. The
window is `EDGAR_DAYS` (7 days), never narrower than the report window, so a Sunday filing
reaches the Monday pass; deduplication by link keeps it single. EDGAR is a regulator
source, not a vendor blog: every retained filing is treated as an incident disclosure,
whichever issuer filed it. `hits.total` is read in both forms — an integer, and the
`{"value": …, "relation": …}` object the service returns today. For the five vendor blogs, alert mode keeps only items whose title
or summary announces a confirmed incident (unauthorised access/exfiltration, breach,
security incident, cyberattack, ransomware attack, compromise, stolen code/data,
intrusion). Titles that read as advice or training (how to, best practices, prevention,
guidance, playbook, tips) are excluded. Those items carry the `incident_officiel` flag and are selected for an alert
even below the ordinary score floor; the other posts from these feeds remain
daily-report material only. In alert mode, official incident disclosures sort ahead of
other alerts so the `ALERT_MAX` truncation cannot drop them, and the official copy is the
one kept when several sources share a link; the daily report keeps its own link order.
`ALERT_MAX` defaults to 10 (ordinary and Orca alerts); a burst of ten official
disclosures can fill the pass, and the rest waits for the next one.
This is what captures the Google disclosure of 29 December
2026 about Gemini 4 Hydrogen/Carbon, which the ordinary alert path could not see (Google
Security Blog is a blog, not a CERT feed) and whose score otherwise stayed below the alert
threshold.

The detection remains keyword-based: unusual phrasings can be missed, and a neutral-looking
post that mentions an incident term can still be retained. It is deliberately
recall-oriented for the official sources; missed or extra items remain in the daily report
as ordinary articles.

**Anthropic** publishes no official RSS feed at the addresses checked (`/news/rss.xml`,
`/news/feed`, `/rss.xml` all return 404); only third-party re-publications exist, and
those are not treated as an official source.

The SEC endpoints answer HTTP 403 to any client that does not **declare** its traffic in
the `User-Agent`, and to two declarations that look right but are not. Measured on
1 January 2027 against `www.sec.gov/cgi-bin/browse-edgar`: `python-requests` 403,
`Python-urllib` 403, a `Mozilla/5.0 … Chrome/122` string 403, `SecDailyBrief/1.0
(+https://github.com/…)` — the form the RFC 9110 recommends — 403, and
`SecDailyBrief/1.0 (contact@example.com)` **200**. So imitating a browser does not help,
and an agent carrying the project URL is refused; software name plus an e-mail address,
nothing else. Only `sec.gov` hosts receive that agent (`HOTES_AGENT_DECLARE` in the
engine), the address comes from the sender address the launcher already passes
(`EMAIL_USER`) and never from a tracked file, and no second agent is tried on a 403 —
SEC rejects both fallbacks, so a retry would only double the requests. Without a contact
the engine declares nothing, logs the absence, and reports `403 SEC: undeclared tool`
rather than counting a network retry. No bypass was attempted: declaring the traffic is
the fix, hiding it would be the incident. The live feed was verified from this
environment (200, 100 entries, 75 118 bytes on the `getcurrent` URL; 200 on the search
endpoint), so the offline fixture is no longer the only coverage.

## Verified, integration pending

Nothing at present.

## Deliberately excluded

| Country | Authority | Why |
|---|---|---|
| CH | BACS (ex-NCSC) | No feed of its own. The federal news service has one, but it carries press releases: conferences, laws, awareness campaigns |
| NL | NCSC nieuws | Covers the same vulnerabilities as the advisories feed, in Dutch and without severity. Collecting both would duplicate every Dutch advisory |
| CZ | NÚKIB | News feed only |
| DK | CFCS | News feed only |
| EE | CERT-EE | News feed only |
| LV | CERT.LV | News feed only |
| ES | CCN-CERT | Answers 403 to non-browser clients; INCIBE covers Spain |

## No usable feed found

| Country | Authority | Status |
|---|---|---|
| GR | EAA / cyber.gov.gr | No public RSS; news page only |
| LT | NKSC | No public RSS; news page only |
| PT | CNCS | A feed exists (`cncs.gov.pt/docs/noticias/feed-rss/index.xml`) but the publisher answers 513 to every non-browser client |

Two external registries were checked as part of this audit: the
[pulsedive/certrss](https://github.com/pulsedive/certrss) registry (37 CERTs) and the
[threatfilter.dev](https://threatfilter.dev/sources) directory (52 feeds). Neither lists
Greece, Ireland or Lithuania, which corroborates the findings above. The certrss registry is
also where the Portuguese feed came from; it was tested and refused.

One source is technically available but outside the current perimeter: **CERT-UA**
(`https://cert.gov.ua/api/articles/rss`). It answers correctly, publishes APT campaign
research rather than vulnerability advisories, updates a few times a year, and writes in
Ukrainian: the campaign names (UAC-0277, LUNEXSTEAL) are Latin, the rest is not.

Third-party bridges (RSS.app and similar) are not an option: they make the watch depend on an
unidentified service that can disappear, change its output, or relay altered content.

[**RSS-Bridge**](https://github.com/RSS-Bridge/rss-bridge) is the honest version of that idea: it
is self-hosted, so nothing is relayed by a stranger. Its 553 bridges contain none for the three
countries still missing: the closest names are Comboios de Portugal and Cybernews, neither a
CERT. Using it would therefore mean writing a PHP bridge per site and keeping a web server
running beside a 15 MB desktop application, and it would not open Portugal at all: the page sits
behind a bot check, which a self-hosted scraper cannot pass either. The gap is the same work in
a heavier runtime, with the same fragility: a scraper that returns nothing looks like a quiet
day, where a dead feed appears in the error line.

## Removed after measurement, 27 November 2026

Each line was checked against seven days of its own feed, counting the items the relevance filter
would still keep. A source that publishes gadgets and discounts has no place in a watch, however
serious it is about technology.

| Source | Items / 7 days | Kept | Why it left |
|---|---|---|---|
| 01net | 30 | **0** | deals and gadgets: `-45 %`, tablets, scooters |
| Korben | 31 | 2 (6 %) | general technology blog |
| Clubic | 50 | 6 (12 %) | deals, robot vacuums, VPN offers |
| Next | 50 | 8 (16 %) | general technology news |
| HackerSploit | (|) | last published February 2023 |
| NetworkChuck | 0 |: | the feed returns nothing |

These produced the noise a reader notices first: *« Oui, on peut faire tourner macOS sur une base
Linux »*, *« Cet aspirateur robot est à -71 % »*. For comparison, the sources kept at the same
measurement: SecurityWeek and The Record 100 %, The Hacker News 85 %, Dark Reading 83 %.

### Re-checked on 28 November 2026

	ools/verifier_refus.py replays the measurement on every refused source: it reads the bold
entries of this page, requests each one, and prints what it answers today. The verdicts below come
from its output, not from memory.

| Source | State on 28 November | Refusal |
|---|---|---|
| vulneraibility.com | 34 entries, last one 16 October | holds, and the site now looks abandoned |
| cve.now | 170 stars, pushed 11 November, Apache-2.0 | holds: its titles are model-written, so untraceable |
| OSV | no feed, per-ecosystem archives | holds: a stack-audit API, not a daily source |
| cvelistV5 | 3 333 stars, pushed today, CVE Program Terms of Use, 3.4 GB | accepted as reference data; optional delta enrichment implemented 25 Dec 2026 |
| trickest/cve | 8 260 stars, pushed yesterday, MIT, 894 MB | holds: 70 % of critical CVEs already carry KEV or SSVC |
| alex-ilgayev/secfeed | 32 stars, last push March 2025 | holds: abandoned, and used only as a candidate list |
| SharonBrizinov/secfeed | 27 stars, last push January 2025 | holds: same |
| EUVD | see above | **the page was wrong**: it is integrated |

## External aggregators evaluated and refused

**[vulneraibility.com](https://www.vulneraibility.com/blog/rss.xml) <!-- statut: refuse -->: a misspelled domain, and a
trademark problem before it is a data problem.** The name is not a word: it is `vulnerability` with
an extra `i`, registered on 2025-11-08, while `vulnerability.com` has existed since 2000-01-19. The
feed answers correctly and looks like a security blog, but of its thirty entries none carries a CVE,
a product or a fix: they are guides, definitions and product pitches, several of which end with
"here is how vulneraibility.com produces it". It is a competitor's content marketing on a domain
built to catch visitors of another site, so it is refused as a source and noted here so that it is
not proposed again.

**[nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) <!-- statut: refuse -->: a
proof-of-concept index with no signal of its own.** It is refreshed in bulk — "Auto Update
2026/12/12 13:53:54", three times a day — and none of the twenty most recent commit titles carries
a CVE. Reading it would mean diffing thousands of JSON files on every run, and the answer it gives
is the one trickest gives: proof-of-concept repositories exist, not which ones matter. CIRCL
already answers the useful half per CVE, with date and source (`published-proof-of-concept`, 325
sightings in three days). Refused for the same reasons as trickest, above.

**[@cve@infosec.exchange](https://infosec.exchange/@cve) <!-- statut: refuse -->: an unofficial CVE
mirror, not a publisher.** Its RSS feed carried twenty posts in fifteen minutes on 12 December
(14:35 to 14:50), eighty an hour and about 1 900 a day, each a CVE record paraphrased from VulDB:
no exploitation evidence, no reporting source, no editorial choice. That is the registry category
this page does not use as a source: CVE List V5 is reference data (`statut: accepte`, collector not
written), OSV is refused, and neither feeds the report with articles.

Two aggregators were examined in November 2026 because they promised to spare us work. Neither
was integrated, and the reasons are worth keeping.

**[EUVD](https://euvd.enisa.europa.eu) <!-- statut: integre -->: ENISA's European Vulnerability Database** is
**integrated**, and this page said the opposite until 28 November 2026. The error was found by
re-reading the code: `collect_euvd` runs in the daily report and in the alert pass, against
`/api/kev/dump`, the European equivalent of the CISA catalogue: 1 783 entries carrying `cveId`,
`euvdId`, `dateAdded` and the sources. What made it look refused is the volume of `/api/search`:
294 entries on 25 November alone, mostly CERT-PL advisories we already collect directly. The
collector therefore reads the KEV dump, keeps only recent additions, and drops any CVE the
American KEV already lists, so the same flaw is not printed twice.

**[cve.now](https://github.com/sazabi/cve.now) <!-- statut: refuse -->: a hosted feed** merging the CVE List, GHSA,
OSV, NVD, EUVD, CISA KEV, EPSS and Exploit-DB into one entry per vulnerability, with RSS, a
JSON API and an MCP server, no account required. Its filters work (`?filter=critical`,
`?filter=kev`), each returning 200 entries. It was refused for one reason above all: its titles
and summaries are written by a model, not by the vendor or the CERT. A brief whose job is to
say whether a version is affected cannot quote a paraphrase: a summary may drop a version
range or invert a condition, and nothing in the entry shows where the phrasing came from. It
also repackages sources already queried first-hand, mixes breach news with advisories, and
re-publishes an entry whenever a proof of concept appears (the guid carries a timestamp, so the
same CVE returns).

**[OSV](https://osv.dev) <!-- statut: refuse -->: Google's open source vulnerability database** has no feed: its
site announces only a blog RSS, and its data arrives as per-ecosystem archives (PyPI 36 MB,
npm 212 MB, Go 12 MB). It is an API for exact lookups, and a good one: querying
`django 4.2.0` returns 96 advisories, version-precise. That is a stack-audit capability,
not a source for a daily brief, and it would mean sending the user's dependency list to a
third party. Left out, but worth remembering if the stack ever accepts a lockfile.

What both do well is deduplicate per vulnerability and merge severity data. That is precisely
what the engine already does across its 208 catalogued sources (190 RSS feeds and 18 API
collectors, at most 206 attempted), with the country provenance kept.

**[CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) <!-- statut: accepte -->: the official CVE List.**
3 324 stars, pushed every few minutes, and the registry every other source derives from. It
offers no daily feed: cves/delta.json covers the window since the mirror last refreshed (404
bytes on 26 November, one updated CVE), and cves/deltaLog.json holds the rolling log at 28,3 MB
for 3 786 entries. The clean interface is the CVE Services API
(cveawg.mitre.org/api/cve/CVE-…, 3,2 KB, no key). Kept out because the engine is
source-driven: an item enters the report because a publisher wrote it, never because a registry
numbered it. Its real use would be a fallback when NVD has not yet analysed a CVE we already
carry: the CNA description and affected versions are there before NVD's are.

**[trickest/cve](https://github.com/trickest/cve) <!-- statut: refuse -->: a public proof-of-concept index.** MIT,
8 255 stars, refreshed daily: one markdown sheet per CVE (CVE-2026-102275.md, 1,4 KB) with
product, versions, CWE, description and the PoC links, at a path derived from the identifier:
the same shape as CISA Vulnrichment. Two bulk files sit at the root, github.txt (17,4 MB) and

eferences.txt (14,4 MB), as CVE-xxxx - url pairs. Refused for now: the SSVC decision we
already read answers the same question authoritatively, and Sploitus, Exploit-DB and the ZDI
feed already carry the PoCs; adopting this one would cost 17 MB a day, or one more request per
enriched CVE, for the number of proofs rather than their existence. The bulk files also hold
noise (dozens of CVE-0000-0000 lines). Worth remembering if SSVC coverage ever feels thin.
Its neighbour [nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) does the same
job with JSON instead of markdown: 8 236 stars, CC0, one file per CVE holding the GitHub API
record of each proof-of-concept repository, refreshed daily. Easier to parse than markdown, and
still the same answer to the same question; the only extra it carries is how many repositories
exist and how popular they are, which does not change a remediation decision.

A third lead came from [haxdoggy/vulnerability-databases](https://github.com/haxdoggy/vulnerability-databases),
a curated directory of vulnerability databases (a README table and a `databases.json`, CC-BY-4.0).
It is a catalogue, not a service: it offers neither an API nor downloadable collections, and its
Europe section lists exactly the CERTs already collected here: which is a useful confirmation
rather than a discovery. Its most interesting entry is **GCVE**, CIRCL's decentralised CVE
database: `https://db.gcve.eu/api/vulnerability/GCVE-1-2026-0001` answers with a CVE-5 style
JSON record. It is a lookup base, like EUVD, not a feed, and the same reasoning applies.

**[alex-ilgayev/secfeed](https://github.com/alex-ilgayev/secfeed) <!-- statut: refuse -->** is a Go aggregator with an
AI summariser, last pushed in March 2025. Nothing in it is usable here, but its config.yml holds
25 feeds, so it was read as a candidate list: 13 are already collected, and of the 12 others,
whose state was checked on 26 November, eight are gone: Threatpost's last entry dates from August
2022, Rapid7's blog answers 404, Veracode's feed is empty, Sophos and Digital Shadows no longer
answer. A namesake, **[SharonBrizinov/secfeed](https://github.com/SharonBrizinov/secfeed) <!-- statut: refuse -->**, is a closer
cousin than the Go one: 346 lines of Python, MIT, SQLite state, a poll every two hours and
notifications to Slack, Telegram, Signal or Discord. Its method is the one refused here: HTML
scraped by regular expressions: and its sources are CISA and CERT-EU, already collected, plus
research blogs. Tested on 26 November: Claroty Team82 answers 410 Gone, SRC Incite and doar-e
publish no feed, Tenable's blog is alive. Nothing added, but one idea worth naming: chat delivery
as an alternative to mail, if alerts should ever reach a phone.

The four survivors are media or vendor research (SecurityAffairs, Ars Technica, ZDNet,
Check Point, Kaspersky, Tenable). None is an advisory source, and the brief already carries sixty
blogs: nothing added.

## Checking a candidate

```bash
curl -sI https://example.cert/feed/          # 200 and an XML content type?
curl -s  https://example.cert/feed/ | head   # <rss> or <feed>, with <item> or <entry>?
```

A feed that answers `200 text/html` is a web page, not a feed. A feed declared on a site is
usually visible in its source as `<link rel="alternate" type="application/rss+xml">`, even
when no RSS icon is displayed.

---

## The eight feed lists examined on 11 December 2026

Two thousand eight hundred and seventy-one feeds were probed across eight curated lists; **67 were
kept** (they took the count from 131 to 198 at the time; it is now 206 attempted with the secondary claims sources, MalwareBazaar, OTX and VulDB included). A list is a starting point, not a source:
each candidate was checked for life, language, publisher and duplication before anything entered
the code.

| List | Entries | Already followed | Probed | Kept | Why the rest was refused |
|---|---:|---:|---:|---:|---|
| `iNadeemDev/cyber-threat-intel-rss-feeds` | 62 | 26 | 36 | 11 | 11 dead, 2 frozen, 4 errors; Cyber Security News and GBHackers refused as aggregators |
| `zer0yu/CyberSecurityRSS` | 1 256 | 49 | 832 | 8 | 371 Chinese + 6 Cyrillic/Greek (not translatable), 456 frozen, 71 dead, 100 errors; model-written summaries refused |
| `thehappydinoa/awesome-threat-intel-rss` | 96 | 32 | 64 | 3 | 28 dead, 8 frozen, 6 errors; HackRead, Anton, UpGuard refused |
| `phretor/infosec-opml` | 807 | 87 | 720 | 22 | 301 frozen, 14 dead, 18 errors; duplicates under other hosts (Google Project Zero, Malwarebytes, Security Affairs) |
| `cudeso/OPML-Security-Feeds` | 161 | 19 | 142 | 4 | 43 dead, 27 frozen, 25 errors; thisissecurity.net redirects to stormshield.com |
| `ransomfeed/cyber-news` | 290 | 63 | 227 | 4 | 59 dead, 33 frozen, 12 errors; Cert.be duplicates CCB Belgique; Wordfence and Sucuri refused |
| `dnlongen/Infosec-News` | 259 | 28 | 231 | 7 | 99 dead, 37 frozen, 29 errors; Outflank answers 403 over HTTPS |
| `inneromost/CybeRSS` | 1 316 (721 in tiers 1–5) | 102 | 619 | 8 | 214 frozen, 38 dead, 8 errors; tier 7 is an archive of 444 dormant or broken feeds |

Siemens ProductCERT came from the same pass: its RSS answers 403, its CSAF feed answers 200, so it
became a collector rather than a feed (`collect_siemens`). Four other lists were examined and
yielded nothing usable: a gist of 2015 (32 feeds, mostly dead; the Australian ACSC feeds answer
403 or hang), kraloveckey's IOC catalogue (436 blocklists, no articles), BrewedIntel's mailing
lists (email only), and kevcooper's index of awesome lists (no feeds at all).
