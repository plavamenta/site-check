# Architecture and API

[← README](../README.md)

The React dashboard communicates with FastAPI over a JSON API. During local
development, Vite proxies requests under `/api` to Uvicorn.

```mermaid
flowchart TB
    UI["Browser: React + Vite dashboard"] -->|"/api"| G["FastAPI + Uvicorn<br/>request validation, access policy, cancellation"]
    G --> D["Domain and DNS"]
    G --> I["Infrastructure discovery"]
    G --> N["Network intelligence"]
    G --> R["Reputation"]
    G --> S["Server-side HTTP/TLS"]
    G --> C["Client-side and threat hunting"]

    I --> SF["Subfinder process"]
    I --> W
    C --> W["Analysis worker processes<br/>static parsing, AST, YARA, IOC"]
    D --> P["External provider APIs<br/>shared connection pool"]
    I --> P
    N --> P
    R --> P
    C --> P
    SF --> Q["Passive subdomain sources"]
    D --> T["Analyzed website"]
    S --> T
    W --> T
```

Target-facing HTTP/TLS connections use validated public IP addresses. The
backend and its workers make the analysis requests; the browser does not need
provider credentials. Analysis workers receive a restricted environment, not
a security sandbox. Subfinder reads its separate provider configuration.

## Backend structure and lifecycle

- `main.py` configures the API, middleware and routers. `security.py` checks
  allowed hosts, blocks cross-site browser requests and limits concurrent
  analyses to eight per process, with a 60-second admission timeout.
- `routers/` validates user input and maps service reports into API responses;
  `schemas/` defines request and response models. `services/` implements
  analysis, provider access, caching and network transport.
- `services/common/process_runner.py` runs and reaps Subfinder, HTML content
  discovery, page and resource analysis, and script inventory subprocesses.
  HTML and JavaScript are inspected statically; no browser is launched.
- `request_cancellation.py` forwards the request body and observes ASGI
  disconnects. Queued requests stop waiting for admission when the client
  disconnects. Running subprocesses are terminated and reaped, including their
  process groups on POSIX.
- `services/common/cancellation.py` propagates cancellation into parallel
  lookups and network checkpoints. Synchronous DNS, provider HTTP and other
  OS calls may need to finish or reach their own timeouts. The reverse proxy
  must propagate client disconnects to Uvicorn for this mechanism to work.
- Abandoned work does not produce a cached empty result. If a cancellation
  response can still be delivered, it uses HTTP 503, `unavailable` and the
  `CANCELLED` error code.

See [HTTP transport and deadlines](http-transport.md) for URL policy, connection
retry behavior and time budgets.

## API response contract

Application JSON responses under `/api` share an envelope, including handled
validation and HTTP errors. Infrastructure failures outside the application
(such as a reverse proxy error or a rejected Host header) may not use it.
The interactive OpenAPI schema is available at `/docs` on the backend.

Example: incomplete DNS lookup with no confirmed public addresses.

```json
{
  "status": "partial",
  "target": "example.com",
  "source": "Multi-resolver DNS",
  "checked_at": "2026-01-01T00:00:00Z",
  "cached": false,
  "data": {
    "domain": "example.com",
    "public_addresses": [],
    "resolution_status": "partial"
  },
  "warnings": ["A resolver returned incomplete responses."],
  "error": null
}
```

| API status | Meaning |
| --- | --- |
| `ok` | The analysis completed; security issues may still be reported. |
| `partial` | Some evidence or completed checks are available, but coverage is incomplete. |
| `no_data` | A completed lookup returned no matching data; not proof of safety. |
| `unavailable` | The required lookup could not be completed; absence is not established. |
| `blocked` | Access or policy prevented the check. |
| `rate_limited` | A provider or endpoint reported a quota or rate limit. |
| `error` | Invalid input, malformed evidence or another lookup failure. |

- `error` is null for `ok`, `partial` and `no_data`; terminal failures have a
  nonempty `code` and `message`.
- HTTP 200 means the application handled the request, not that every provider
  succeeded. The application returns HTTP 400 for invalid targets, 422 for
  invalid typed parameters (including unsupported `scheme` values), and
  appropriate HTTP errors for other failures.
- `target` is null if there is no validated target. `checked_at` is
  timezone-aware UTC and describes the observation when supplied by the
  service, otherwise report assembly time. `cached: null` means cache
  provenance is not reported. The flag describes the backend, not the browser.
- Service-specific findings (such as `NXDOMAIN` or `potential_dangling`) belong
  in `data`; they are not additional API statuses.

### Model and error handling

`schemas/api.py` defines the envelope and status enum. Every successful API
response has an analysis-specific Pydantic payload model. Models for HTML,
resource, discovery, DNS-security, server-side and provider-health reports
validate known fields strictly while preserving supplemental evidence and
omitting absent optional fields. A generic envelope is reserved for HTTP
error responses.

Outcome classification lives in the analysis family's `outcomes.py`.
`services/common/outcomes.py` supplies a `ServiceReport` with typed failure
metadata separate from public evidence. Use its `copy()` when extending a
report, and the worker result protocol when transferring it between processes.
`services/common/api_result.py` serializes the public report through
`respond` / `wrap`; do not classify failures by diagnostic message text.

Validate provider payloads before interpreting findings. A malformed response
must not become fabricated zeroes or a successful negative result. DNS
timeouts are not negative DNS answers. Unexpected programming errors return
a generic HTTP 500 rather than being presented as invalid user input.

### Request diagnostics

`request_logging.py` assigns a server-generated `X-Request-ID`.
Structured request-completion logs contain the ID, method, route template,
status and duration. Unexpected errors use the same ID and record exception
type and stack locations without exception arguments or raw target/query
content. Uvicorn's access log is separate; see
[security settings](setup.md#security-settings) for query redaction.

## Backend caching

Application report caches use `services/common/ttl_cache.py` with
service-specific TTLs, capacities and cacheability rules. The cache uses
monotonic time, expires entries relative to lookup completion, evicts the
least recently used entries at capacity and returns isolated copies.

Concurrent requests for a key share an in-flight lookup; different keys do
not hold a shared lock while waiting for providers. Where supported, explicit
refresh invalidates the completed entry and joins any in-flight operation.
A failed refresh does not restore stale data. An in-flight operation continues
while an interested caller remains; after all callers disconnect, it is
abandoned and a later request can start a new lookup after cleanup.
A completed cached observation is marked `cached: true`; callers joining an
in-flight report receive `false`.

| Selected cache | TTL | Capacity |
| --- | --- | --- |
| DNS resolver comparison (complete results with addresses) | 30 seconds | 128 |
| Reputation (per provider) | 20 minutes | 256 |
| Security headers, CORS, OPTIONS, public documents, TLS capabilities (shared) | 20 minutes | 256 |
| Subfinder discovery | 1 hour | 8 snapshots (up to 50,000 names each) |
| Reverse IP and RNIDS WHOIS (separate instances) | 1 hour | 256 each |
| IANA RDAP service registry (internal bootstrap list) | 24 hours | 1 |
| IPinfo Lite (shared by Domain and Network Intelligence) | 15 minutes | 512 |

Cache policies differ by service; a failure is not a fresh successful
observation. Composite domain analysis assembles its individual checks
rather than caching the whole report. Caches are in-memory and process-local.
Restarting the backend clears them; multiple backend workers do not share
entries. Request coalescing is not rate limiting.

## Frontend result ownership

The frontend separates analysis results, report generation, collected evidence
and display status:

| Location under `frontend/src/` | Responsibility |
| --- | --- |
| `api/client.js` | Validates the wire envelope, enforces request deadlines and exposes fields from `data` with metadata under `report.api`. HTTP errors throw `ApiError`; terminal outcomes also throw unless the caller explicitly requests their report with `keepReport`. |
| `context/` and `hooks/` | Shared domain and scope data, module-specific analysis state, network inventory, Check All and analysis coverage. |
| `context/ReportRunProvider.jsx` | Gives Quick Scan, report generation and retry a shared run gate; publishes reports and compatible raw response transfers together. |
| `utils/analysisResults.js` | Owns the investigation lifetime and dispatches completed API outcomes to reusable responses, the evidence journal and page availability. Shared DNS requests and results belong to the same lifetime. |
| `utils/analysisRequestIdentity.js` | Supplies a common exact-request key and detached native response snapshots for report reuse and transfer. Ambiguous duplicate parameters are never reused. |
| `utils/requestOrdering.js` | Tracks authoritative GET observations by request identity; retains at most 1,024 completed keys plus active requests. |
| `utils/reportRequestCache.js` | Short-lived reuse of exact applicable GET results for report generation (up to 48 entries, 60 seconds). Normal tab requests use the backend's cache policy. |
| `utils/collectedEvidence.js` | Bounded in-memory journal of completed API calls (200 entries / approximately 6 MB), separate from the current result for a module. |
| `utils/reportPlan.js`, `utils/reportRetry.js`, `hooks/useReportTransfer.js` | Select checks, schedule shared requests, retry incomplete sections and hydrate compatible native analysis panels. |

The normalized hostname, scheme, supported path, investigation scope, selected
IP and semantic request options identify applicable observations. Credentials,
raw query values and fragments are not transferred between analyses.

Keep observation time, provider/cache provenance, warnings and partial results
distinct from display status. Do not replace stronger observations with a
stale or failed retry. A shared raw response cannot be split into fabricated
provider evidence: the report may hold a newer section result separately
when replacing the whole response would degrade another section. Report export
rows (schema version 1) are bounded separately from raw response transfer.
Cancellation does not turn a late response into completed report evidence.

Changing the investigation clears reusable observations, the evidence journal,
page availability and the shared DNS cache together. Requests from an earlier
investigation cannot publish results into the new one. Cache invalidation
does not erase historical evidence. The selected report and compatible native
transfer are published atomically; a collected-evidence export does not replace
the native transfer. Component and hook state continues to own interactive
panel selections and in-progress checks. Frontend `not_checked`, running and
report cancellation states are not backend API outcomes.

A newer issued GET for the same identity owns current reusable results and
availability. An older completed call remains historical evidence, but cannot
overwrite current state or be newly imported into native panels. Cancellation
of an ordinary request does not erase the last completed observation.
Explicit refresh bypasses HTTP reuse and invalidates frontend reuse for the
same identity; DNS discovery and comparison share an invalidation family, as
do Subfinder pages for the same scope. Both DNS routes forward refresh to
their shared backend cache. Other services retain their own backend cache
policies. The shared frontend DNS cache uses the observation timestamp rather
than extending its validity on every cached response. Coalesced DNS lookups
remain active while at least one caller is waiting; cancellation of the last
caller aborts the underlying HTTP request. Explicit defaults for web scheme
and path are equivalent to omitted defaults in request identity.
