# Source proposal — Sec_Daily_report-

## What and why

- Source name:
- Official page:
- Feed / API URL:
- RSS or API collector:
- What no current source covers:

## Licence and redistribution

- [ ] I have read the source's licence or terms (link: )
- [ ] The text may be redistributed, or the PR limits itself to metadata with attribution
- [ ] Attribution to keep is stated in `SOURCES.md`
- [ ] No account, paywall, invitation or WAF bypass is used

## Contract and safety

- [ ] No secret in the URL; key variable name only (never its value):
- [ ] HTTPS, redirected or refused per the shared policy
- [ ] Every response is bounded; measured payload size (bytes, decompressed if relevant):
- [ ] A new state file, if any, is bounded, atomic and in the erase registry
- [ ] Failure paths leave a coherent state and never suppress the report

## Tests and docs

- [ ] Minimal fixture added under `tests/sources/<slug>/` (no user data)
- [ ] Nominal test through the real collector (no network)
- [ ] Sad/hostile case (HTML 200, missing date/title, malformed or oversized response)
- [ ] Completeness tests (unique name/URL, weight, collector, EXTRA_SOURCE_NAMES)
- [ ] `SOURCES.md` and any published counters updated
- [ ] I did not edit `vendor/veille.py` or `vendor/engine.json` by hand

## Commands run

```
python _check_veille.py
python -m pytest -q
ruff check --select F,E9,B veille.py tests
```
