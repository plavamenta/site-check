# Refactor regression baseline (Phase 0)

This document fixes the starting point for the reliability, maintainability,
performance and security refactor. **No user-facing functionality, endpoint,
production code or dependency is changed in Phase 0.**

- Baseline commit: `fa48d67c251228cab17ca69042d8a17e6ca124e4` (main).
- Recorded: 2026-12-30.
- Existing CI: `.github/workflows/ci.yml` (Python 3.14 and Node 24).

## 1. Reproduce the baseline

From the repository root, run:

```sh
cd backend
python -m pip install -r requirements-dev.txt
python -m pip check
python -m pytest tests/ -q
cd ../frontend
npm ci
npm test
npm run lint
npm run build
```

The following were measured on the unchanged baseline in the review workspace:

| Check | Baseline |
| --- | --- |
| Backend suite | 785 passed; 396 subtests passed |
| Frontend suite | 208 passed; 0 failures |
| Frontend ESLint | Passed |
| Frontend Vite 8.4.6 build | Passed |
| Main JS entry | 405.41 kB; 131.53 kB gzip |
| Main CSS entry | 98.68 kB; 17.00 kB gzip |

With the Phase 0 test additions, the full suites returned 208 frontend
passes and 8 TODOs (216 cases), plus 785 backend passes, 5 expected
failures and 396 passing subtests. Lint and build passed again. The
built frontend asset filenames and reported sizes were unchanged.

Frontend ran with Node 24.24.0. Backend ran on the available Python 3.12.16
environment (including FastAPI 0.165.0, Starlette 1.10.0, Crawlee 1.11.8 and
pytest 9.2.0), not the exact Python 3.14/pinned environment in CI.
Re-run that exact environment before merging. Bundle sizes are build output,
not a measurement of browser performance or actual network transfer. Provider
latency, memory consumption and live scan timings are not established here.

## 2. Contracts and invariants to preserve

### Backend wire response

`backend/schemas/api.py` defines the public envelope. For example, using
synthetic DNS evidence:

```json
{
  "status": "no_data",
  "target": "example.com",
  "source": "DNS",
  "checked_at": "2026-12-30T14:00:00Z",
  "cached": false,
  "data": {},
  "warnings": [],
  "error": null
}
```

The seven wire outcomes are `ok`, `partial`, `no_data`, `unavailable`,
`blocked`, `rate_limited` and `error`. The four terminal failure outcomes
require an error object containing a code and a message; successful,
partial and no-data outcomes have a null error. Cache provenance is
boolean or null, and timestamps describe the observation rather than
when a frontend panel was opened. Individual findings in `data` are
distinct from the outcome of the request. HTTP errors use the envelope
where defined; not all provider failures are HTTP errors.

`frontend/src/api/client.js` validates the wire envelope, exposes the
analysis fields and preserves metadata under `api`. It throws an
`ApiError` carrying the typed outcome for failures unless the caller
requests `keepReport` for a successful HTTP response. HTTP failures
still throw. UI states (`not_checked`, `checking`, `observed`, etc.)
and report-only `cancelled` are not additional backend wire statuses.

### Target, result and report identity

Preserve the normalized hostname, exact HTTP(S) scheme and supported
path, investigation scope, selected IP (when relevant), and semantic
request options. Do not merge evidence belonging to different
identities. URL credentials, query values and fragments must not be
propagated. Backend target validation should match the supported frontend
policy; R11 documents a known inconsistency rather than current behavior.

Keep observation time, provider/cache provenance, warnings, errors and
partial results distinct. No data, provider failure, cancellation, an
unstarted check and an observed clean finding are not interchangeable.
A failed retry must not erase better historical evidence or imply it was
freshly rechecked; a successful dependency rerun should update its
corresponding evidence. Keep the journal of collected evidence separate
from the current result identity and do not duplicate requests just to
render an existing result elsewhere.

Preserve the existing tab layout, Quick Scan, Report Builder selections,
privacy protections, report export bounds and manual-consent behavior.
The report uses schema version 1; raw response transfer is separate from
the bounded export rows. Existing tests cover request deduplication,
scope, privacy, pagination, verification, status/error contracts,
SSRF, redirects, cache, report transfer and export.

## 3. Known defects, reproduced offline

These are executable tests of the **desired corrected behavior**.
They are expected to fail on the starting commit, not evidence of a fix.

| ID | Observed defect on baseline | Expected result | Fix phase |
| --- | --- | --- | --- |
| R01 | DNS verification gives `ok` after incomplete discovery | `partial`, preserve discovery warning and verified rows | 1 |
| R02 | All verification batches return `no_data`, aggregation gives `ok` | Keep `no_data` | 1 |
| R03 | CNAME inspection gives `ok` after incomplete discovery | `partial` with discovery warning | 1 |
| R04 | Retry runs verification for mapping, but leaves old verification result | Update improved dependency; leave unrelated rows untouched | 1 |
| R05 | Typed rate-limit error is reduced to generic error status | Preserve `rate_limited` | 1 |
| R06 | Older failed live result overrides newer successful report for same domain check | Prefer newer applicable observation | 1 / 6 |
| R07 | Late-arriving older cached 404 supersedes newer 200 for the same page | Keep the newer observation | 1 / 6 |
| R08 | A request resolving after cancellation is marked completed | Keep it cancelled, without transferring that late result | 1 / 4 |
| R09 | RDAP accepts HTTP 200 JSON array, then raises AttributeError | Return structured failure | 2 |
| R10 | DoH accepts HTTP 200 JSON array, then raises AttributeError | Return structured failure | 2 |
| R11 | VirusTotal URL route forwards malformed port, nonstandard port or path longer than supported UI limit | HTTP 400 without contacting the provider | 3 |

Test files:

- `frontend/tests/regressionBaseline.test.js`: eight Node TODO tests.
- `backend/tests/test_regression_baseline.py`: five pytest cases (two
  malformed payload cases and three parameterized URL validation cases).

The Node TODOs execute assertions and report the current failing assertion;
they do not fail the suite or strictly enforce an unexpected pass. The
pytest cases use strict `xfail` with the observed exception type;
an unexpected pass fails the suite. In both suites remove the
corresponding marker as part of the fix, and rerun the complete suite.
Never silence a new failure with a TODO/xfail merely to keep CI green.

Run only the reproductions from the repository root:

```sh
(cd frontend && node --test tests/regressionBaseline.test.js)
(cd backend && python -m pytest tests/test_regression_baseline.py -rx -q)
```

## 4. Remaining coverage to add with implementation

Some risks need component-level integration tests, explicit policy decisions
or representative performance measurements. Phase 0 does not claim to
have tested or fixed them:

- Overlapping Quick Scan/Report Builder operations; exact-target transfer
  hydration (including section-only selections); retry transfer consistency;
  per-section export truncation.
- Central error classification and request-ID log correlation, shared timeout
  budgets and per-provider failure isolation.
- Backend cancellation, worker/process cleanup and redirect/SSRF policy.
- Cache concurrency, deduplication/refresh, snapshot-copy cost and expiry.
- Switching domain, URL, scope and selected IP while work is in flight;
  progressive display and consistency of result state and collected journal.
- Browser smoke checks for existing flows, representative timing and memory
  measurements, and CI security checks.

No new tabs, analyses, providers, reports or background-job API are added
by this preparation. A background job architecture should only be assessed
later if measured workloads justify it. Rate limiting remains a final
hardening step after regressions and architecture are stabilized.

## 5. Refactor acceptance gate

For every subsequent phase:

1. Run existing and new regression tests; remove only resolved markers.
2. Compare API semantics and target identity against Section 2.
3. Run lint and build; compare entry sizes with Section 1.
4. Verify affected flows manually or with appropriate integration tests.
5. Keep each fix independently reviewable and revertible.

## 6. Phase 1 — Report Builder and Analysis Status

Phase 1 resolves frontend guards R01–R08, which now run as normal tests
without TODO markers. Thirteen additional lifecycle regression cases cover
exclusive report-run ownership, cancellation with existing evidence intact,
empty partial discovery, definitive CNAME absence, retry freshness and native
transfer quality, exact resource/CORS target restoration, scope/page identity,
export bounds and typed failures.

The report and native transfer are published together. Quick Scan, selected
report generation, collected-report generation and retry share a single
run gate, so a late completion cannot replace another active run. Report
retry refreshes required discovery/address lookups, preserves stronger
earlier observations, and updates the dependency rows it actually reran.
A shared raw response is retained as a whole if replacing it would degrade
another section: the report can record a newer section result without
manufacturing combined raw provider evidence. Full per-section ownership
of results is reserved for the central-state refactor.

These changes retain existing analyses and export formats. The section
warning marks export size limits, not a provider failure and not a change
to the observation's original status. Backend worker cancellation, request
deadlines, wider provider failure classification, cache design and full
result-state consolidation remain in their planned phases.

Verified results in this review workspace:

| Check | Phase 1 |
| --- | --- |
| Frontend tests | 229 passed; 0 TODOs; 0 failures |
| Backend tests | 785 passed; 5 expected failures; 396 passing subtests |
| ESLint | Passed |
| Vite build | Passed |
| Main JS entry | 407.01 kB; 132.14 kB gzip |
| Main CSS entry | 98.68 kB; 17.00 kB gzip |

The five expected backend failures are R09–R11, deliberately unchanged.
The backend verification uses the same available Python 3.12.16 environment
described above. A live browser smoke test could not be completed because
the local Chromium/Playwright browser executable was unavailable. Before
merging, manually verify Quick Scan/Report Builder mutual exclusion,
cancellation, retry, CORS-only and resource-only transfer in a connected
browser and re-run CI in its pinned environment.

## Phase 2 and Phase 3 status

Phase 2 resolved R09 (RDAP non-object response) and R10 (DoH non-object
response). Phase 3 resolves R11 (the three VirusTotal URL validation
variants). These five cases now run normally, without any expected-failure
markers. See [backend API contract](backend-api-contract.md) and
[shared transport](http-transport.md) for design details and limitations.
