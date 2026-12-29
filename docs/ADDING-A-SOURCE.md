# Adding a source to the watch engine

This is the contributor path for a new RSS feed or API collector. It is deliberately manual and
testable without network: a maintainer reviews the change, then re-pins the application with
`tools/fetch_engine.py`. **Never edit the application's `vendor/veille.py` or `vendor/engine.json`
by hand** — the engine repository is the source of truth.

The catalogue is large (`SOURCES.md` lists the current 206 sources). Before proposing anything,
search `RSS_SOURCES`, `COLLECTEURS` and `SOURCES.md` for the same publisher, the same domain and
the same data. A second feed of the same publisher usually adds noise, not corroboration.

## 1. Choose the shape

- **An RSS/Atom feed** → one entry in `RSS_SOURCES` (name, url, category, country, language and the
  options the neighbouring entries use), plus a weight in `SOURCE_WEIGHTS`.
- **A JSON/XML API or a CSAF/TAXII endpoint** → a collector function, a name in
  `COLLECTEURS`/`EXTRA_SOURCE_NAMES`, a weight, and the key plumbing if the API needs a credential.
  Never put a secret in the URL. A new key must go through the encrypted store, the child secret
  pipe and the documented environment variable — never in `config.json`.
- **Reference data** (e.g. a CVE description catalogue) is not a source of articles. It must not
  add an article, raise a score or trigger an alert; make that rule explicit in its tests.

## 2. Licence and redistribution first

Record in `SOURCES.md` and in the PR: the source's official page, its licence or terms, whether
the text may be redistributed, and the attribution required. If the terms are not clear, mark the
source **candidate only** and wait for the maintainer's decision (the NÚKIB precedent). Do not
copy the feed's data into the repository beyond the minimal test fixture; say where the fixture
came from and that it contains no user data. Do not scrape behind an account or bypass an
invitation, a paywall or a WAF.

## 3. Security checklist (the six questions of docs/RELEASE.md in the application)

1. **Network** — HTTPS only unless a documented exception exists; requests through the shared
   public-host helper with DNS pinning; redirects refused or revalidated hop by hop.
2. **Secrets** — which header carries the key; never logged; no auth header survives a redirect;
   never in a URL, an error string, the report or a fixture.
3. **Bounds** — every external response is read as a bounded stream; any new limit comes with a
   measurement on the real payload and a floor test. No unbounded `.json()`, `.content` or ZIP
   decompression (`file_size` is a claim, not a proof).
4. **Validation** — ids, versions and fields are checked at the boundary; malformed input yields
   a short error, never a raw exception copied into the report.
5. **Persistence** — a new state file is in the erase registry, written atomically and bounded.
6. **Failure paths** — an HTTP error, a changed structure, an empty answer and a timeout must
   leave a coherent state; a collector failure must not suppress the report.

## 4. Tests that a contribution must add

No test may reach the network. Put a minimal fixture under `tests/sources/<slug>/` (name it in the
PR) and a test that actually drives `collect_rss` or the new collector:

- one nominal entry: title, link, date, category, weight;
- one hostile/sad case: HTML served with 200, missing date, missing title/link, malformed JSON,
  oversized response or a non-HTTP(S) link;
- the duplicate/aging rule the source needs (if it has one);
- for an API: the recorded request URL/method and non-secret headers, and the refusal when the
  key is absent or the response redirects.

Use the existing shared helpers (`fetch_feed`, `_lire_borne_ferme`, `_json_borne`) rather than
writing a new parser. Add the source to the completeness tests: unique names/URLs, weight present,
collector registered and `EXTRA_SOURCE_NAMES` consistent. Show that the test fails without the
parser change (`pytest -q tests/... -k <name>`).

Run at least:

```bash
python _check_veille.py
python -m pytest -q
ruff check --select F,E9,B veille.py tests
```

## 5. Documentation and PR

Update `SOURCES.md` (name, URL, cadence, licence, attribution, limits) and any count the README
publishes. In the PR description state: what the source adds that no current source covers, its
cadence and typical volume, the licence, the optional key variable (name only), the measured
payload size, and the tests run. Use the source PR template (`.github/PULL_REQUEST_TEMPLATE/source.md`).

A curator/maintainer decides acceptance. A green test proves the contract, not the editorial
value, the licence or that the feed will stay alive. The application re-pin and the release remain
the maintainer's work; do not touch a version, a tag or a release.
