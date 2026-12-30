# Architecture and API

[← README](../README.md)

## Architecture

The React dashboard communicates with the FastAPI backend through a JSON API. During local development, Vite proxies requests under `/api` to the backend.

```mermaid
flowchart TB
    UI["Browser: React + Vite dashboard"] -->|"/api"| G["FastAPI + Uvicorn<br/>host check, cross-site block, security headers"]
    G --> D["Domain and DNS"]
    G --> I["Infrastructure discovery"]
    G --> N["Network intelligence"]
    G --> R["Reputation"]
    G --> S["Server-side HTTP/TLS"]
    G --> C["Client-side and threat hunting"]

    I --> SF["Subfinder process"]
    I --> W
    C --> W["Analysis worker processes<br/>static parsing, AST, YARA, IOC"]

    D --> P["External providers<br/>shared connection pool"]
    I --> P
    N --> P
    R --> P
    C --> P
    SF --> Q["Passive subdomain sources"]

    D --> T["Analyzed website"]
    S --> T
    W --> T
```

Connections to the analyzed website are made only to DNS-validated public addresses. Subfinder and the analysis workers run as subprocesses that do not receive provider API keys in their environment.

### Analysis lifecycle

- `services/common/process_runner.py` starts and reaps Subfinder, HTML content
  discovery, client-side page analysis, resource analysis and script inventory.
  Existing per-analysis concurrency slots and hard timeouts stay in place.
  The HTML and script workers inspect the selected page directly using the
  existing pinned HTTP client; no crawler scheduler or browser is involved.
- `request_cancellation.py` observes the ASGI disconnect event while forwarding
  the original request body. An abandoned queued request stops waiting for an
  analysis slot. Running subprocesses are terminated and reaped; on POSIX
  their process group is terminated as well.
- `services/common/cancellation.py` propagates cancellation into bounded
  parallel lookups and network checkpoints. Already running synchronous DNS
  and HTTP calls may have to finish or reach their existing timeout; arbitrary
  OS calls cannot be interrupted safely. Cancellation requires the reverse
  proxy to propagate the client disconnect to Uvicorn.
- Cancelled work is not stored as an empty or partial result. When a response
  can still be delivered, cancellation uses HTTP 503 with the existing
  `unavailable` status and a `CANCELLED` error code. No endpoint or new
  user-facing analysis has been added.

### API response contract

Every JSON endpoint under `/api` returns the same outer envelope (including HTTP
errors). The Pydantic models and status enum are in `backend/schemas/api.py`.
For example, a DNS lookup with incomplete evidence and no confirmed public addresses:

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
| `ok` | Requested analysis completed. A negative security finding can still be a successful analysis. |
| `partial` | Useful evidence or some completed checks, but coverage is incomplete. |
| `no_data` | Successful lookup returned no matching data; not proof of safety. |
| `unavailable` | The required lookup could not be completed; absence is not established. |
| `blocked` | Access or policy prevented the check. |
| `rate_limited` | The provider or endpoint reported a quota/rate limit. |
| `error` | Invalid request, malformed response, or another lookup failure. |

- `error` is null for successful, partial and no-data outcomes; terminal
  failures have an object with `code` and `message`.
- HTTP 200 means the analysis request was handled, not necessarily that all
  providers succeeded. Invalid input, validation failures and unexpected server
  errors retain their HTTP 4xx/5xx codes and use the same envelope.
- `target` is null when no validated target is available. `checked_at` is UTC:
  the service's existing observation time when available, otherwise report
  assembly time. `cached: null` explicitly means cache provenance is not reported.
  The cache flag describes the backend report, not a browser cache hit. A
  completed cached result is marked `true`; callers sharing an in-flight lookup
  receive `false`. The composite domain analysis is not itself cached.
- Service-specific findings (for example `NXDOMAIN`, `potential_dangling`,
  `observed` and `preloaded`) remain inside `data`, along with existing evidence.
  Existing report fields are preserved while the central frontend API client
  validates the envelope and exposes metadata as `report.api`.
- DNS timeouts are not negative DNS answers. Incomplete address-family checks
  are displayed as incomplete rather than "No records found".
- The generic envelope is modeled for every endpoint; the core domain, scope,
  DNS, subdomain and domain history payloads also have explicit Pydantic schemas. Other complex
  provider payloads retain their existing object shape inside the typed envelope.
- This is a wire-format change: update and restart the backend and frontend
  together. External API consumers must read result fields from `data`.
  Provider rate-limit reporting is standardized here, but application rate
  limiting is not introduced.

### Backend caching

All application-level report caches use `services/common/ttl_cache.py`.
Instances retain service-specific TTLs, capacity limits and cacheability rules.
The cache uses monotonic time, expires entries relative to successful lookup
completion, evicts least-recently-used entries at capacity, and returns isolated
copies. Concurrent requests for the same key share one in-flight operation;
different keys do not hold a shared lock while waiting on providers. Explicit
refresh, where already supported, removes a completed entry and reuses any
in-flight operation for that key; a failed refresh does not restore stale data.
A shared operation continues while at least one interested caller remains.
It is abandoned once all callers disconnect; a new caller arriving during
cleanup waits and can start a fresh lookup.

| Cache | TTL | Capacity |
| --- | --- | --- |
| DNS resolver comparison (complete results with addresses) | 30 seconds | 128 |
| Reputation (per provider) | 20 minutes | 256 |
| Security headers, CORS, public documents, TLS capabilities (shared; namespaced keys) | 20 minutes | 256 |
| Subfinder discovery | 1 hour | 8 snapshots (up to 50,000 names each) |
| Reverse IP (VirusTotal) and RNIDS WHOIS (separate instances) | 1 hour | 256 each |
| IANA RDAP service registry (internal bootstrap list) | 24 hours | 1 |
| IPinfo Lite (shared by Domain and Network Intelligence) | 15 minutes | 512 |

Other services already using TTLCache keep their existing expiration and
cacheability policies. Transient provider failures are not stored as fresh
successful reports. Overall domain analysis is assembled from its individual
checks, some of which may reuse cached results. Caches are in-memory and
process-local: restarting the backend clears them and multiple workers do not
share entries. Request coalescing is not an application or provider rate limiter;
different keys may trigger concurrent provider requests.

### External provider HTTP connections

`services/common/provider_http.py` shares a process-local requests HTTPAdapter
(and urllib3 connection pools) across trusted provider API calls. Each call
uses a fresh Session to keep cookies, credentials and other per-request state
isolated. This covers VirusTotal (reputation, reverse IP and DNS history),
crt.sh, IANA/RDAP, IPinfo, RIPEstat, ProxyCheck, AbuseIPDB, URLhaus, urlscan.io,
ThreatFox and Google DNS-over-HTTPS. Existing timeout, redirect, proxy, TLS verification
and API error-handling settings are retained.

The transport normally retains pools for up to 32 origins and up to eight
connections per origin (per pool manager, with separate managers for configured
proxies). Extra concurrent connections can be opened when necessary rather
than waiting for pool capacity; this is not a concurrency or rate limiter.
No automatic retries are added. Non-streaming responses are read by requests;
bounded streaming history clients consume or close responses with a context
manager. The shared transport is closed at process exit.

Target-facing HTTP/TLS analysis, including redirect checks, CORS, public
documents and client-side analysis, keeps its existing destination validation
and IP-pinned connections. Those connections, HSTS preload's existing
IP-pinned client, DNS resolver sockets and WHOIS are not routed through the
provider pool.

### Project structure

```text
site-check/
├── .github/
│   ├── workflows/
│   │   ├── ci.yml
│   │   └── security.yml
│   └── dependabot.yml
├── backend/
│   ├── main.py
│   ├── security.py
│   ├── request_cancellation.py
│   ├── validators.py
│   ├── error_handlers.py
│   ├── routers/
│   ├── schemas/
│   ├── services/
│   │   ├── client_side/
│   │   ├── common/
│   │   ├── discovery/
│   │   ├── dns/
│   │   ├── domain/
│   │   ├── network/
│   │   ├── reputation/
│   │   ├── server_side/
│   │   └── threat_hunting/
│   ├── tests/
│   ├── .env.example
│   ├── requirements.txt
│   └── requirements-dev.txt
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   ├── components/
│   │   ├── context/
│   │   ├── hooks/
│   │   ├── pages/
│   │   ├── styles/
│   │   └── utils/
│   ├── tests/
│   ├── package.json
│   └── vite.config.js
├── docs/
├── LICENSE
├── README.md
└── SECURITY.md
```
