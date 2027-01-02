# HTTP transport and request deadlines

[← Architecture](architecture.md)

SiteCheck separates requests to analyzed websites from requests to trusted
intelligence providers. Target connections use an IP-pinned HTTP client;
provider APIs use a pooled Requests transport.

## Target HTTP and TLS connections

`backend/services/common/web_target.py` validates URLs, paths and redirect
destinations. `http_client.py` opens pinned connections and retrieves one
HTTP hop; `document_connection.py` controls connection attempts,
`redirects.py` tracks redirect traversal and `document_fetch.py` handles
bounded document retrieval and robots policy.

- Initial page paths must be ASCII, start with a single slash and be at most
  2,048 characters; whitespace, invalid percent escapes, backslashes, raw
  query parameters and fragments are rejected. Credentials are not accepted.
  VirusTotal page lookups accept the selected hostname, default HTTP/HTTPS
  port and no query or fragment.
- Redirect analysis validates each destination and can report cross-host,
  scheme and allowed alternative-port changes (HTTP 80/8080, HTTPS 443/8443).
  CORS GET and ordinary HTML retrieval stay on the selected hostname and
  default ports. OPTIONS/preflight does not follow redirects. Public documents
  stay on same-host HTTPS without query parameters or fragments; cloud content
  discovery stays on same-host HTTPS and does not fetch bucket contents.
- Script/resource collection uses same-origin redirects for external resources,
  checks robots policy and requires opt-in for cross-origin collection.
  HTTPS-to-HTTP resource downgrades are rejected. Where query parameters are
  permitted, only a bounded allowlist with short non-sensitive values is
  accepted over HTTPS. Displayed URLs redact query values.
- Redirect trails detect loops and allow at most ten transitions. Every
  destination is resolved and checked before connecting. A DNS answer set
  containing any non-public address is rejected.
- Connections use one validated numeric address, preserve Host/SNI and verify
  TLS certificates. Up to three connection attempts prefer IPv4 while allowing
  an IPv6 attempt when available. TLS errors are not retried. The target
  transport does not pool connections or automatically retry HTTP responses
  or follow redirects.

## Provider connections

`backend/services/common/provider_http.py` shares an HTTPAdapter and urllib3
connection pools across trusted API calls: VirusTotal, crt.sh, IANA/RDAP,
IPinfo, RIPEstat, ProxyCheck, AbuseIPDB, URLhaus, urlscan.io, ThreatFox,
Google DNS-over-HTTPS and OSV. Each call uses a fresh Session, isolating
cookies, credentials and other per-request state.

The adapter maintains pools for up to 32 origins, eight reusable connections
per origin (per pool manager, including configured proxies). It can open extra
connections rather than waiting for pool capacity; this is not a rate or
concurrency limiter. Provider integrations disable automatic redirects;
the adapter has no automatic retries. Non-streamed responses are limited to
10 MiB and streamed callers enforce their own bounds and close the response.
The transport closes at process exit.

Target HTTP/TLS, the fixed-host HSTS preload client, DNS sockets and WHOIS
do not use the provider pool.

## Deadlines and cancellation

`backend/services/common/deadline.py` uses monotonic absolute deadlines.
Nested scopes can shorten, but cannot extend, their enclosing deadline.

| Scope | Budget |
| --- | --- |
| Pinned target DNS wait | Up to 5 seconds |
| Target connection / idle socket timeout | Up to 5 seconds |
| Individual target HTTP hop (DNS, connection, headers, body) | 12 seconds |
| Header/redirect trace, CORS and OPTIONS analysis | 35 seconds |
| Client-side HTML network analysis | 17 seconds |
| HTTPS content discovery network analysis | 13 seconds |
| HTML and content discovery worker hard limit | 20 seconds |
| Each public document, including legacy security.txt fallback | 20 seconds |
| Script/resource collector soft budget | 35 seconds |
| Script/resource worker hard limit | 50 seconds |
| Subfinder process hard limit | 200 seconds |
| Frontend request guard (fetch and response parsing) | 150 seconds |
| Frontend Subfinder request guard (including admission) | 280 seconds |

These scopes do not all have the same start time. A network budget is not
the total time spent waiting for API admission or all analysis work.

A per-connection timer interrupts target sockets at the deadline, including
slow header/body delivery that avoids an inactivity timeout. Responses
arriving after the deadline are not accepted as successful observations.
Pinned DNS waits use a bounded pool; an executing OS resolver call cannot
be forcibly interrupted. Provider requests use connect/read timeouts and
monotonic budget checks; individual Requests/OS calls may still block until
they return or reach their own timeout. WHOIS, DNS query lifetimes, TLS-only
probes and subprocesses have protocol-specific limits.

The frontend combines caller cancellation and a clearable deadline with
`AbortSignal.any()`. A guard races the complete fetch/parse operation against
cancellation so even a transport that ignores abort cannot keep the request
pending. A local deadline surfaces as `TIMEOUT` / `unavailable`, distinct
from caller cancellation. Publication of a returned report to the cache,
journal and availability store occurs only after the guard succeeds; late
transport results cannot publish observations. A failed GET invalidates
short-lived report reuse, and an explicit refresh invalidates it before
fetching. Neither removes historical evidence from the journal. The backend
observes ASGI disconnects, abandons queued work and terminates active analysis
subprocesses; cache lookups share work while an interested caller remains.
Manual single-operation analyses use a shared request owner for loading,
duplicate prevention, cancellation and cleanup. This covers header and CORS
checks, client HTML and resource analysis, script collection, DNS and
certificate history, DNS security and comparison, wildcard/CNAME checks,
cloud storage, IP privacy, BGP and reputation lookups. Unmounting a panel
or changing its request scope cancels pending work; switching between
persistent tabs does not. Editing a web target cancels the corresponding
analysis, and withdrawing reputation consent cancels its pending lookups.
Explicitly cancelled CORS comparisons retain completed observations. A
retired request cannot publish panel state or clear a newer request's loading
indicator. AbuseIPDB cancellation stops waiting for address discovery without
cancelling a shared DNS lookup. Automatic paginated discovery and
multi-target inventory batches manage their own request lifecycle.
Coverage snapshots use the same status classifier and retain typed provider
failures separately from the display message and report metadata.
See [request lifecycle](architecture.md#backend-structure-and-lifecycle).
There is no universal end-to-end backend hard deadline or rate limiter.
