# Cyber security & OSINT watch

A self-hosted daily intelligence brief **built for a European footprint**. It catalogues 212 public sources — 193 RSS feeds and 19 API collectors — and attempts up to 210 of them in a fully configured run (CERT Santé is temporarily disabled since 18 December 2026; NÚKIB (Czechia) stays in offline observation while its redistribution rights and mixed feed are unresolved; four API collectors stay idle without their optional tokens and the optional VulDB CVE monitor is off by default). The report counts only the sources actually attempted: a disabled feed or an unconfigured collector is neither a success nor a failure. It removes the noise, scores what matters for a given organisation, and sends one e-mail: every morning at 06:00.

No dashboard, no account, no SaaS. A Python script, four GitHub Actions workflows, and your inbox.

> **Public repository, 29 December 2026.** This repository starts a clean public history.
> The previous private repository, its history and pull requests are kept in the private
> archive `itsanewborn-GIT/Sec_Daily_report--archive-2026-12-29`; no release or tag was
> published at the switch.

---

## What it does

Every morning, the report arrives with:

| Section | Content |
|---|---|
| **Top priorities** | The five most dangerous items of the day, all sources merged |
| **Still relevant** | KEV entries first seen 3 to 14 days ago and still worth attention |
| **Alerts & Vulnerabilities** | Per source: CISA KEV, GitHub Advisory, NVD, national CERTs, vendor advisories |
| **Dark web & Ransomware** | Claimed victims, leak sites, French breach trackers |
| **News & Media · Threat Intelligence · Blogs & OSINT** | Long-form analysis and press, scored and deduplicated |
| **Your stack** | Box, Slack, Teams, Outlook, Microsoft 365, QRadar, Avigilon: only items with a real security signal |
| **European focus** | The same items, regrouped by the countries where IBM operates: 29 entries, EU included |
| **National CERT & trusted sources** | A ready index of the footprint's 29 entries, EU included, so you know where to look next |
| **Exploited by vendor** | KEV entries of the last 30 days, grouped by vendor |
| **Trend** | Seven-day comparison, volume, severity split, most active sources |

Each line carries what you actually need to triage it: severity badge, country flags, product affected, MITRE technique, actor, EPSS probability, CVSS score, reference links, and (when several outlets covered the same story) how many of them did.

Every HTML entry that has a description gets the **same bounded summary treatment**, regardless of its score: one line, at most **240 characters**, cut on a sentence or word boundary, without repeating a title that already contains it. A long source description (the OpenEMR advisory exceeded 1,400 characters in the 23 December report) is shortened; an orange `important` item no longer stays bare while only red ones get text. GitHub advisories use their fuller API `description` (previously only its ~120-character `summary`), and a VulnCheck KEV entry whose only detail is provenance says explicitly that the source supplied no vulnerability description. The native text report and the original source link keep their existing roles.

The daily HTML email and every alert email (ordinary and AI/Orca) end with the same
“Partager sur” footer: X, Bluesky and Telegram logo links, then Discord as a plain text
link (its logo is not used). Discord has no pre-filled web intent: its text link opens
https://discord.com/app where the message is pasted.
The plain-text email alternative carries the same share URLs in clear. Chat alert posts (Slack, Discord, Telegram) are not
changed by this footer. Logos are the only remote resources in
those HTML emails; loading them reveals the reader's IP to the GitHub Pages host, and a
client that blocks images shows the alt text while keeping the link usable. A daily share
digest is still written to `partage.json`; an alert computes its own ephemeral payload and
never overwrites the daily digest. Alert shares point at the self-hosted daily page and
the anchor of the first alert (`#alerte-CVE-…`), never at a single external source; they
contain one link only. The shortener (cached per process) applies to alert links and to the
daily share digest embedded in the daily HTML and text emails. It tries is.gd, then TinyURL
if is.gd fails, through hardened public GETs with a five-second budget per service and a
160-byte cap; each failure is logged. Only a strictly shorter URL is accepted, and when both
services fail the original URL is cached for the process so HTML, text and JSON keep the
same fallback.
Optional CVEListV5 enrichment (`CVE_LIST_V5_ENABLED=1`, off by default) reads only the latest GitHub release delta (622 KB and 356 CNA descriptions on 25 December), verifies its published SHA-256, caps ZIP/JSON sizes and entries, caches the last tag, and fills a missing article description only when that CVE is already corroborated by at least two distinct sources in the current batch (counted on the raw results before `group_articles`, so a source folded into `also_covered` still counts). It never changes a score. It adds no article, score or alert and never uses the 712 MB full archive.
X weighted-280 and Bluesky-300 limits are enforced. Chat alerts (Slack, Discord, Telegram)
take the same style as the user's X alert template: the header is
`🚨 New #Cybersecurity alerts`, then at most three `- KEV CVE-…:` / `- CVE-…:` lines with
up to five factual keywords from the title (four or five usually, three when a generic
title supplies none), completed in order with `known exploited`, the source and
`score N`, not severity/CVSS; `+N more on the page` for an alert beyond the three shown
and one `Details: <short link>` line. The genuinely pending queue beyond the batch says
`+N more in the next alert`, not "on the page". There is no French header or timestamp
in chat. X, Bluesky and Telegram “Partager sur” texts use this same template: the header
carries `#Cybersecurity`, the message ends with one short `Details:` link and has no final
hashtag line. The daily share lists the day's retained priorities; an alert share lists up
to three compact alert summaries (`+N more on the page` when applicable). Orca shares keep
their `AI security alert: …` format. Discord has no pre-filled text share: its email entry is
a plain text link, not a logo. Orca chat alerts use `🚨 New AI security alerts`, the same three-line cap and
separate surplus/pending counters, and an explicit final
`Source: Orca AI Incident Archive (CC BY 4.0)` attribution line.

---

## Built around a European footprint

This is not a global feed reader with a European filter bolted on: the orientation is in the design.

- **European focus is the section that matters.** Every item mentioning a country of the footprint is regrouped there, so a German advisory about a French subsidiary does not disappear among two hundred headlines. The footprint **ships with 29 entries**, EU included, and lives in `config.json`: change the file and the section follows. The **214 sources** (193 feeds and 21 API collectors) stay in the code: they are URLs and categories, not a perimeter.
- **The national CERTs of the footprint are queried directly** (CERT-FR and ANSSI, CERT-EU, BSI, NCSC-NL, CERT-SE, CCB, CIRCL, CSIRT Italia, INCIBE, NCSC UK, NSM and the others) and the report always closes with their index, even on a quiet day. That is the part that tells you where to look next.
- **ENISA's EUVD** collector runs alongside CISA's KEV, so the European vulnerability database is covered, not only the American one.
- **French-language sources are read in French**, never machine-translated (Next, 01net, Zataz, Korben, Clubic, IT-Connect, FrenchBreaches, Le Monde Informatique) because a French breach rarely reaches the English press.
- **NIS2, GDPR, RGPD, DORA** are recognised keywords, and the Benelux plus France weigh more heavily than a passing mention of another country.

Change `COUNTRIES` to your own perimeter and the section follows. The default is Europe (Belgium, France and their neighbours first) because that is where the reader sits.

---

## How relevance is decided

Scoring is deliberately simple and shows its arithmetic:

```
CVE cited            +3      actively exploited     +6
zero-day             +4      active campaign        +3
ransomware           +3      threat report          +3
named actor          +2      mass impact            +3
your stack           +2      country of interest  +3 / +1
target product       +2      breach with PII      +5 / +8
```

- **🔴 critical** at 10 points, **🟠 important** at 5.
- **Cross-source coverage** overrides age: three independent sources covering the same CVE on the same day earn +3 and escape any penalty. A lone exploit for a four-year-old flaw is capped just below critical; a two-year-old flaw that four outlets suddenly discuss is not.
- **Same decision morning and hour.** Alerts apply corroboration and SSVC enrichment before choosing, as the daily report does. An article with several CVEs uses the most severe SSVC decision; cached decisions, including empty 404 answers, are refreshed after seven days.
- **Deduplication** works on links and on CVE sets. A story carried by five outlets appears once, with `Also covered by:` listing the others.

The aim is not to rank vulnerabilities by CVSS: it is to rank them by how much they concern *your* organisation, today.

---

## Sources

**193 RSS feeds and 19 API collectors**, in five families:

```
CERT & institutions   CERT-FR, CERT-EU, CISA, NCSC-NL, BSI, CERT-SE, NCSC UK…
Vendors & labs        Cisco PSIRT, Palo Alto, FortiGuard (PSIRT + Outbreak), AWS,
                      Cloudflare, Microsoft, Elastic,
                      Unit 42, SentinelOne, Rapid7, Malwarebytes, Bitdefender…
Press & analysis      BleepingComputer, The Record, SecurityWeek, The Hacker News,
                      Krebs, Dark Reading, CSO, Infosecurity, Next, 01net, Zataz…
Exploit & CVE feeds   Sploitus, CVEfeed, oss-security, GitHub Advisory, Metasploit
Ransomware            Ransomware.live, RansomLook, FrenchBreaches, Databreaches
```

Collectors query APIs rather than feeds: **CISA KEV**, **GitHub Advisory**, **Ransomware.live** (victim claims, plus PRO TAXII group profiles when `RANSOMWARE_API_KEY` is set), **RansomLook** (daily victim claims by API, with claim-quality filtering and volume surges), **Have I Been Pwned**, **EUVD (ENISA)**, **Red Hat** (CVE API), **NVD** (23 vendors), **Metasploit** (newly armed modules, computed as a diff against the previous run), **GCP** (security bulletins, dated from their own `Published:` field) **Siemens ProductCERT** (CSAF feed — its RSS answers 403) and **SEC EDGAR** (Form 8-K Item 1.05 disclosures, read from EDGAR's full-text search over a date range; its `getcurrent` feed served only about 1 h 30 of filings), plus **VulnCheck KEV** (free Community token; exploited-in-the-wild catalogue published before CISA), **AlienVault OTX** (free optional API key; recent public community pulses, report-only, fixed low weight, never an alert on its own), **VulDB** (optional public RSS; CVE entries tagged Risk: critical only, cached hourly, attribution CC BY-NC-SA 4.0, base weight 1 and never an alert on its own), and **FortiGuard IPS signatures** (the vendor's signature update log read per CVE: only newly added *critical* signatures for CVEs from 2020 onwards, one article per CVE, fixed weight 2, never an alert on its own — a batch of signatures is not a disclosure, it only says the vendor thinks the flaw worth blocking). FortiGuard's **Outbreak Alert** feed is served first when several sources cover the same CVE: it is the only Fortinet feed that reports active exploitation.

The nineteen API sources count Ransomware.live victim claims and its PRO TAXII group profiles separately, and include the low-weight unverified claim collectors Ransomfeed.it/ThreatCluster plus the optional read-only MalwareBazaar metadata collector (168 h API window, one article per signature over the last 24 h, with a numeric mass-impact alert threshold at 50 distinct labelled samples; weekly alert dedupe). VulnCheck KEV needs the optional `VULNCHECK_API_KEY` below, MalwareBazaar needs `ABUSECH_AUTH_KEY`, and AlienVault OTX needs `OTX_API_KEY`; without their key those collectors are not attempted and the other sources continue. The report denominator follows the same rule. A VulnCheck response must carry a well-formed `data[0].sha256`: the archive is not downloaded without it, and a different digest is a visible source error. The optional VulDB RSS monitor needs no key: it is off by default (`VULDB_RSS_ENABLED=1`) and its stack filter is on by default (`VULDB_STACK_ONLY=1`); without the switch no request is made. It stores critical CVE entries seen in `vuldb_seen.json` (72 h, 4 000 entries max) because the 100-entry feed covers only about 1 h 30; the hourly alert pass and the dedicated no-email `--vuldb` poll fill that cache; the daily report rereads it, and on a feed error still uses the cached entries while showing the error.

Enrichment adds context without adding a line, and never blocks the report: **EPSS** from FIRST and **CVSS with the affected product** from the NVD CPE are cached and optional, while **exploitation and public proof-of-concept sightings** from [Vulnerability-Lookup](https://vulnerability.circl.lu/) (CIRCL) — Shadowserver, CIRCL KEV and social reports — are queried on every run, up to three pages of 1 000 per type. A source that fails never blocks the report: it is listed in an amber banner, and a source that stops publishing is reported separately from one that answers with an error.

---

## How it runs

Five GitHub Actions workflows, no server:

```
main.yml      05:58, 07:28, 08:58 UTC   the daily report
alerte.yml    every hour (minute 17)   immediate alerts
verifier.yml  every pull request        the offline checks, blocking
codeql.yml    push, pull request, weekly CodeQL analysis
vnu.yml       manual, optional          HTML report checked by the Nu Html Checker
```

The `verifier.yml` one touches no state and needs no secret: it installs the dependencies, then runs the offline checks and `pytest` on every pull request and every push to `main`. Its job is to make a dependency bump or a contributor's patch fail *before* the merge rather than in the 06:00 run.

State lives on a dedicated `data` branch (seen links, a SQLite history, API caches) committed as a single force-pushed commit. That keeps `main` clean and makes a fresh clone fully functional.

SQLite schema upgrades are transactional per step and use `PRAGMA user_version` as the only
authority. Before upgrading an existing `stats.db`, the engine writes a consistent
`stats.db.bak-v<old>-<timestamp>` via SQLite's backup API; a failed step rolls back only that
step, and a database newer than the engine is refused with a readable log instead of guessed.
The report still sends when the history database is unavailable (the old warning remains).

For the application, the engine also writes a versioned final run event when `RUN_EVENT_FILE`
names a local path (schema `secdailybrief.run`, version 1): mode, outcome (`sent`, `noop`,
`preview`, `degraded`, `uncertain`, `refused`), source counters, database state, duration,
optional edition id, and per-channel/per-attachment results (`delivered`, `failed`, `skipped`,
`uncertain`). The file never contains a URL, an address or a body. A channel that explicitly
failed is kept in `alertes_en_attente.json` and only that channel is retried; an uncertain
delivery is recorded but never replayed automatically. Disabled/unconfigured sources stay out
of the attempted denominator.

Chat alert targets come from the `WEBHOOKS` JSON list and may be `slack`, `discord`,
`telegram` or `bluesky`. A `bluesky` target carries an account identifier and an app
password. The engine opens an AT Protocol session only on `https://bsky.social` (accounts
hosted on that PDS; identifiers on another PDS are not resolved), derives a
deterministic TID from the post text, checks `getRecord`, then writes with `putRecord`; the
same text is never posted twice and an existing record with different text is refused. The
Bluesky text is composed separately with a conservative local count (NFC, combining marks
excluded; extended grapheme clusters such as ZWJ emoji may count as several units) kept at 300
units and 3,000 UTF-8 bytes (ordinary
alerts: same `🚨 New #Cybersecurity alerts` header, compact lines and one short link; Orca
alerts keep their CC BY 4.0 attribution). Only the failed channel is retried and an
uncertain delivery is not replayed automatically; the retry queue stores the bounded text
but never the identifier, password or session token. A channel marked failed — including a
deterministic 4xx or an invalid credential — stays queued, within the outbox bound, until the
configuration is corrected or the run succeeds.

**Official incident disclosures** are a separate alert channel. In alert mode the engine
also polls the official security feeds of Google, Microsoft, AWS, Apple and OpenAI, plus
SEC EDGAR for Form 8-K Item 1.05. EDGAR is read from its full-text search over a date
range (`q="Item 1.05"`, `forms=8-K`, `dateRange=custom`) rather than from `getcurrent`:
that feed returns only the most recent filings — 100 entries covered 1 h 28, measured on
1 January 2027 — so a daily pass missed every filing outside that hour without saying so.
The search returns the filings of the period, and each result carries an `items` list, so
the engine keeps a deposit only when it declares 1.05 instead of guessing the item from a
summary; a filing appears only because an exhibit mentions the item (Soluna Holdings,
17 December 2026: items 1.01, 3.02, 8.01, 9.01) and is dropped. The collector window is
`EDGAR_DAYS` (7 days by default), never narrower than the report window, so a Sunday
filing shows up in the Monday pass; link-level deduplication keeps it single. EDGAR is a
regulator source, not a vendor blog: every filing that declares Item 1.05 is kept,
whichever issuer filed it. For the five blogs, only
posts whose title or summary announces a confirmed incident (exfiltration, unauthorized
access, breach, security incident, cyberattack, ransomware attack, compromise, stolen
code/data, intrusion) are kept and flagged `incident_officiel`; titles that read as advice
or training (how to, best practices, prevention, guidance) are excluded. These items are selected for an
alert even when their ordinary score is below the usual floor. Other posts from those
feeds stay in the daily report only. In alert mode an official incident disclosure is
also ordered before other alerts, so it is not cut by the `ALERT_MAX` cap (default 10), and when
several sources share the same link the official disclosure is the one kept. The daily
report keeps its own link order. Anthropic has no official RSS feed at the
checked addresses, so it is not integrated. The SEC 403 is explained and fixed: the
endpoints refuse a client that does not **declare** its traffic in the `User-Agent`, and
they also refuse the form most guides recommend — `SecDailyBrief/1.0
(+https://github.com/…)` answered 403 where `SecDailyBrief/1.0 (contact@example.com)`
answered 200, measured on 1 January 2027; imitating a browser answered 403 as well. Only
`sec.gov` hosts receive that agent, built as software name plus the sender address the
launcher already passes (`EMAIL_USER`), with no address written in a tracked file; no
second agent is tried on a 403, since SEC rejects both fallbacks. Without a contact the
engine declares nothing, logs it, and reports `403 SEC: undeclared tool` instead of
counting a network retry. For the five vendor blogs, incident detection stays
keyword-based: unusual phrasings can be missed and residual false positives are possible;
those posts remain in the daily report.

Schema version 3 adds `scores_fantomes` next to the real history. This **shadow score**
(`SCORE_FANTOME_VERSION = 1`, `evaluer_score_fantome`, `appliquer_score_fantome`) is a
measurement only: it never changes `Article.score`, `severity`, sorting, alert selection or
thresholds. Confirmed exploitation counts once (6 points) whatever combination of text,
CISA KEV, VulnCheck KEV, EUVD KEV, SSVC active or a public exploit module reports it;
SSVC `poc` and Metasploit modules count as the lower PoC level. CIRCL sightings feed this
shadow only: an `exploited` sighting from an operator source (Shadowserver honeypot, CIRCL KEV
catalogue) counts as confirmed exploitation, a `published-proof-of-concept` sighting as PoC;
social posts and third-party KEV catalogues are not confirmations. EPSS, zero-day, ransomware,
impact, campaign, CVE, threat, actor, country, target, stack, breach, source reliability and
the context specific to a collector stay separate categories. KEV registries are excluded
from independent corroboration; that shadow count is by publisher family (`FAMILLES_SOURCES`,
e.g. CISA advisories and CISA KEV advisories are one family, Microsoft MSRC and Microsoft
Security are one family), not by feed. The KEV floor and the old-source age cap are deliberately
not applied. `comparer_scores_fantomes` compares real and shadow rankings day by day
(top-k overlap, Kendall tau-b, threshold crossings and mean category points); the
comparison starts with schema v3 data and never claims a backtest of older rows. Treat it as
an observation before changing any threshold, not as a replacement score. It is a new
multi-axis model, not only a de-duplication of exploitation: severity is counted once,
source reliability is applied uniformly outside exploitation registries, and collector
context is explicit. Ranking differences therefore measure the whole proposal, not the
isolated causal effect of one rule. A day where tau-b is undefined (no informative pair)
reports `None` and is excluded from the mean.

Three safety nets worth knowing about:

- **One report per day.** If the 05:58 run succeeded, the later slots exit in seconds. `forcer: true` (or `FORCE_VEILLE=1`) overrides it: useful for a manual test.
- **Dead man's switch.** Each run pings Healthchecks.io. If no ping arrives in 24 h, you get told the bot itself is down, rather than assuming a quiet day.
- **Alert mode.** The hourly workflow only mails on genuinely urgent items: 14 points, or 5 if the product is in your stack. It reuses the same collectors and the same corroboration/SSVC enrichment as the report with an 8-hour window, so an actively exploited CVE reaches you within an hour instead of waiting for the morning.

---

## Getting started

```bash
pip install -r requirements.txt
```

### Secrets you must provide

The tool sends mail through SMTP, so it needs a mail account. Three secrets are mandatory: there is no default that would let it run without them. A fourth, `GITHUB_TOKEN`, is supplied by Actions and must not be created.

| Secret | Required | What it is | Where to get it |
|---|---|---|---|
| `EMAIL_USER` | **yes** | The account the report is sent from | Your provider, e.g. `sender@example.com` |
| `EMAIL_PASSWORD` | **yes** | An **application password**: never the account password | Gmail: Account → Security → 2-step verification → App passwords. Any provider offering SMTP works |
| `RECIPIENT_EMAIL` | **yes** | Where the report is delivered, usually the same address |: |
| `GITHUB_TOKEN` | **automatic** | Supplied by Actions and used by the GitHub Advisory collector. **Never create it, never store it yourself** |: |
| `NVD_API_KEY` | no | Raises the NVD rate limit: one CVSS lookup every 0.7 s instead of every 6.5 s, so 30 per run instead of 10 | <https://nvd.nist.gov/developers/request-an-api-key> |
| `RANSOMWARE_API_KEY` | no | Adds victim claims and group names from Ransomware.live | <https://www.ransomware.live/> |
| `VULNCHECK_API_KEY` | no | Adds the VulnCheck KEV Community catalogue, including exploited vulnerabilities not yet in CISA KEV; without it this collector stays silent | <https://console.vulncheck.com/settings/tokens> |
| `ABUSECH_AUTH_KEY` | no | One shared abuse.ch Auth-Key for MalwareBazaar, ThreatFox, URLhaus and YARAify; currently enables only the read-only MalwareBazaar `recent_detections` metadata collector. No upload/download of samples; the other three are reserved collectors | <https://auth.abuse.ch/> |
| `OTX_API_KEY` | no | Free AlienVault OTX (LevelBlue) API key: adds recent public TLP white/clear community pulses to the daily Threat Intelligence section, fixed weight 1, one article per pulse, never an alert on its own; read-only activity endpoint, no pulse submission | <https://otx.alienvault.com/settings> |
| `HEALTHCHECK_URL` | no | Dead man's switch for the daily report, 24 h period. **Must be a different UUID from the alert one** | <https://healthchecks.io/> |
| `HEALTHCHECK_URL_ALERTE` | no | Second, separate check for the hourly run; configure a 1 h period. **Must be a different UUID from the daily one** | <https://healthchecks.io/> |

> ⚠️ **The two healthcheck URLs are read by the workflows, not by the script**: they are a `curl` at the end of each job, not a variable the Python reads. Point both at the same UUID and a failed daily report will look exactly like a quiet alert run: you lose the only signal that tells you the bot itself has stopped.
>
> ⚠️ **Nothing in this table is ever committed.** `.env` is already in `.gitignore`, and a leaked token is revoked at the provider, never simply edited out of a file: git remembers.

### Where to put them

Locally, export them in your shell: the script reads environment variables, not a `.env` file:

```bash
export EMAIL_USER="sender@example.com"
export EMAIL_PASSWORD="xxxx xxxx xxxx xxxx"
export RECIPIENT_EMAIL="me@example.com"
```

On GitHub, under **Settings → Secrets and variables → Actions → New repository secret**, with exactly these names. The workflows pass them to the script; nothing else has to be configured.

### SMTP defaults

Gmail is the default. For another provider:

| Variable | Default | Notes |
|---|---|---|
| `SMTP_HOST` | `smtp.gmail.com` | Your SMTP server |
| `SMTP_SECURITY` | `ssl` | `ssl` or `starttls`; any other value is refused before sending |
| `SMTP_PORT` | `465` with `ssl`, `587` with `starttls` | Adjust if your provider differs |
| `EMAIL_ENCODING` | `base64` | `8bit` sends a smaller message when the server accepts it |

### First run

Then a first run:

```bash
python veille.py
```

The first launch builds a baseline: KEV and Metasploit caches are filled and existing links are recorded, so the first report is smaller than the following ones. That is expected, not a bug.

On GitHub, once the secrets are in place, the workflows take over: no further setup.

### Checking by hand, without sending anything

Five modes exist so a doubt can be settled without waiting for the next scheduled run. None of
them sends an e-mail on its own, and the first three write no state:

| Command | What it answers |
|---|---|
| `python veille.py --essai-edgar [days]` | Does the SEC source answer, with this agent? Prints whether a contact is declared (never the address itself: `EMAIL_USER` is personal data and CI logs are public), the window actually read and the filings kept. Defaults to `EDGAR_DAYS`; exits non-zero if the collector reports an error |
| `python veille.py --preview` | What would today's report look like? Writes `preview.html` and `preview.txt` (see `PREVIEW_OUT`), sends nothing, touches no state. Counts on the whole source list: several minutes |
| `python veille.py --check-feeds` | Which feeds are dead? |
| `python veille.py --check-links` | Are the country links still alive? |
| `python veille.py --vuldb` | Poll the VulDB RSS alone and fill its cache, without an e-mail (needs `VULDB_RSS_ENABLED=1`) |

`--essai-edgar` needs only `requests` and `feedparser`, no SMTP configuration, no database and no
lock: it is one read of the full-text search, so it is the cheapest way to check a machine, a
proxy or a declared contact without installing anything else.

---

## Configuration

All values are environment variables, all optional:

| Variable | Default | Effect |
|---|---|---|
| `WINDOW_HOURS` | `27` | Look-back window; 24 h plus margin for schedule drift |
| `MAX_PER_SOURCE` | `30` | Items kept per source, highest score first |
| `MAX_EMAIL_ARTICLES` | `1000` | Hard cap on a single e-mail |
| `MAX_EMAIL_BYTES` | `8000000` | Byte cap on the rendered report (`0` disables it); above the cap after reduction, no e-mail is sent and the run exits non-zero |
| `CORROBORATION_MIN` | `3` | Sources needed to corroborate a CVE |
| `MAX_CVSS` | `30` / `10` | CVSS lookups per run, depending on `NVD_API_KEY` |
| `ALERT_THRESHOLD` | `14` | Score that triggers an immediate alert |
| `ALERT_STACK_THRESHOLD` | `5` | Same, for a product in your stack |
| `ALERT_MAX` | `10` | Items per alert e-mail (ordinary and Orca alerts); the rest waits for the next slot |
| `FORCE_VEILLE` |: | `1` sends a report even if one already went out |
| `IGNORE_SEEN` | `1` | `0` replays items already delivered |
| `SEND_IF_DEGRADED` | `0` | `1` sends the report even when the watch is degraded (no reachable source, more than 30 % in error, KEV down) |
| `BUDGET_ENRICHISSEMENT` | `600` | Seconds from the start of the run: after it, enrichment loops and any new collector attempt stop (`BudgetCollecteEpulse`) and the run counts as degraded |
| `PREVIEW` |: | `1` or `--preview`: writes `preview.html` and `preview.txt`, sends nothing, touches no state |
| `PREVIEW_OUT` | `preview` | Path prefix for the preview files |
| `ARCHIVE_DIR` | `archive` | Where the report actually sent is archived: `AAAA-MM-JJ.html`, `.txt` and `.partage.json`. The daily public page reads these three files |
| `ARCHIVE_JOURS` | `30` | Days of report archive kept; older files are pruned at each run |

Your own organisation is described in `config.json`, at the root of the repository: `countries` (the footprint used by the European section), `stack` (your actual tooling) and `targets` (the vendors and products you care about). The file ships with the defaults (**29 countries, 7 stack products, 81 targets**) so a missing file changes nothing at all. Copy `config.example.json` to `config.json` and edit only what you need.

> **Public fork warning.** `config.json` is not ignored by Git. If you commit your footprint, stack or targets to a public fork, they are readable by everyone. The `data` branch in the same repository also holds state (seen links, a SQLite history, API caches), and rewriting it does not remove copies already published. Use a private repository for organisation-specific configuration and state.

Two rules, and they are enough:

- an entry you provide **replaces** the default carrying the same name (a country code, a stack product, the target list as a whole);
- `null` **removes** it.

Everything else (the scoring, the thresholds, the source list) stays in `veille.py`, because that is logic rather than perimeter. A malformed file is refused at startup with the offending section and field named, rather than a section quietly missing from the report.

### Adding a product to your stack

`STACK_PRODUCTS` maps a name (the one printed in the report) to the phrases that identify it, lower-case and matched on word boundaries. One entry is enough: the report header, the stack section and the alert threshold all follow from the dict.

```python
STACK_PRODUCTS["GitLab"] = ["gitlab", "gitlab ci", "gitlab runner", "gitlab self-managed"]
```

Two things worth knowing before adding one:

- **The words you choose decide the noise.** `box` and `teams` needed guards in the code (*black box*, *box office*, *security teams*) and `outlook` needed a filter for every market study titled *Threat Outlook 2027*. A bare common word matches everything. Give the phrase, not the word: `box drive`, not `box`.
- **A stack hit is loud by design.** Any article naming the product scores +2, and the alert threshold drops from 14 to 5, so a careless keyword turns the hourly alert into a newsletter. Add the product you actually run, not the one you keep reading about.

The dict order is the order the sections appear in the report, and each one keeps at most six articles per run, 24 in total.

---

## Dependencies

`requirements.txt` pins the two runtime dependencies, but CI never installs it directly. The four
workflows install a lock with `pip install --require-hashes`: `requirements-ci.lock` in `main.yml`
and `alerte.yml` — the jobs that hold `EMAIL_PASSWORD` and a write-scoped `GITHUB_TOKEN` while they
parse untrusted feeds — and `requirements-dev.lock` in `verifier.yml` and `codeql.yml`. Every
transitive package is pinned by version **and** SHA-256, so a swapped release or a typosquatted
pick-up fails the install instead of running in the job that holds the secrets (audit finding S-23).

`tests/test_dependances.py` fails if a workflow goes back to `-r requirements.txt`, or if a lock
entry loses its hashes. After changing a requirement, regenerate both locks and commit them with
the change:

```bash
pip-compile --generate-hashes --output-file requirements-ci.lock requirements.txt
pip-compile --generate-hashes --output-file requirements-dev.lock requirements.txt requirements-dev.txt
```

## Tests

```bash
python _check_veille.py     # offline, no network, ~50 named checks
pytest                      # the same ground, through pytest
```

The offline suite covers scoring, deduplication, CVE extraction, country and stack detection, feed edge cases (undated entries, HTML served instead of XML, moved addresses) and the silence detection. It runs in a second and needs no credentials, which is why `verifier.yml` runs it on every pull request and every push to `main`. A red check stays red on the pull request: and, on a public repository, the commit that would break the morning report is stopped at the door rather than discovered at 06:00.

An optional manual workflow, `vnu.yml`, downloads the pinned Nu Html Checker
(`vnu` 26.12.22, MIT, SHA-256 checked) and runs `tests/test_vnu_html.py` against
a representative HTML report. The test is skipped in normal local runs unless
`VNU_BIN` points to the checker. This is an HTML-conformance check, not a
security-source check: its content has no role in the report.

A fourth step in the same workflow guards the secrets themselves. GitHub scans provider credentials on public repositories for free, but the **generic** patterns (private keys, connection strings) are reserved for organization-owned repositories, and this one sits under a personal account. [`gitleaks`](https://github.com/gitleaks/gitleaks) covers that ground instead, with its default rules. The same check can run before the commit rather than after the push:

```bash
git config core.hooksPath scripts/hooks   # once, from the repository root
```

The hook then runs `tools/garde_fous.py chemins --action commit --staged`: it blocks secrets and
oversized changes, warns on sensitive code without blocking normal maintenance, and leaves
automatic merge unauthorised. CI applies the same policy to the pull-request and `main` diffs.
Untrusted third-party text must pass through `tools/garde_fous.py texte` before entering a
state document. See [SECURITY.md](SECURITY.md) for the rules and the explicitly controlled
bypass. Without `gitleaks` on your `PATH`, that scan is skipped with a message, CI repeats it,
and the path policy still runs.

---

## What this is not

It is not a vulnerability scanner, not a SIEM, and not a threat-intelligence platform. It does not touch the dark web or connect to any closed forum. It reads public feeds and APIs, and formats what it finds.

It also has opinions: a two-year-old exploit ranks below a fresh exploitation, three outlets matter more than one, and a product in your stack is worth more than a product you do not run. Those choices live in the scoring function, and they are meant to be edited.

---

## Support

If this tool saves you time, you can buy me a coffee:

**https://www.buymeacoffee.com/bsky.scl**

It funds the sources that cost money to query, and the occasional evening spent chasing a feed that quietly changed address.

---

## License

Apache License 2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). Use it, fork it, adapt it
to your own organisation; keep the licence and attribution notices.
