# Shared HTTP transport and request deadlines (Phase 3)

The existing API endpoints, tabs and findings are unchanged. The public
destination policy is now in `services/common/web_target.py`, pinned connection
classes and one-hop HTTP requests in `services/common/http_client.py`, and
connection retries in `services/common/document_connection.py`. All HTTP
target observations (headers, CORS/OPTIONS, public documents, HTML, cloud
content and script/resource collection) use the shared transport.

## URL and redirect policy

- Initial page paths are ASCII, at most 2,048 characters, without user
  credentials, raw query parameters, fragments, invalid percent escapes,
  whitespace, or control characters. Validate before URL joining/parsing,
  and before contacting VirusTotal. The VirusTotal page lookup accepts
  only the selected hostname and default HTTP/HTTPS port.
- Server-side redirect analysis still reports cross-host, scheme and allowed
  alternative-port changes. Client-side and CORS stay on the selected
  hostname/default ports. Cloud content discovery remains HTTPS-only and
  does not fetch storage endpoints directly. Public documents stay on
  same-host HTTPS without query parameters or fragments. Script/resource
  collection still enforces its original origin and robots policies.
- `RedirectTrail` checks canonical URLs, detects loops and bounds transitions
  to ten. Per-analysis evidence and redirect display remain separate.
  A redirect's DNS answers are resolved and checked before its next request;
  a mixed public/private answer set is refused.
- Target connections use one validated numeric address, original Host/SNI
  and normal TLS verification. Up to three connection attempts are allowed,
  preferring IPv4 with an IPv6 attempt where available. No retry after a
  certificate failure or HTTP response, and no automatic redirects or target
  connection pooling. This unifies the previously different header-fetch
  retry behavior with the document-fetch policy.

## Deadlines

`services/common/deadline.py` uses monotonic absolute time and nested scopes
that can shorten, but cannot extend, the enclosing deadline.

| Scope | Budget |
| --- | --- |
| Pinned target DNS wait | 5 seconds maximum |
| Target connection / idle socket timeout | 5 seconds maximum |
| Individual target HTTP hop (DNS, connection, headers, body) | 12 seconds |
| Header/redirect or CORS analysis | 35 seconds |
| Client-side HTML network analysis | 17 seconds |
| HTTPS content discovery | 13 seconds (inside existing 15 s crawler handler) |
| Each public document, including legacy security.txt fallback | 20 seconds |
| Script/resource collection | Existing 35 s collector budget now propagated to HTTP |
| Frontend request guard | 150 seconds |
| Frontend Subfinder discovery guard | 280 seconds (existing 200 s scan plus queue allowance) |

A per-connection timer interrupts target sockets at the deadline, including
a peer that sends header/body bytes slowly enough to avoid an inactivity
timeout. Responses that arrive after the deadline are not accepted as
successful observations. The DNS wait is bounded by a small shared pool;
OS getaddrinfo calls already executing cannot be forcibly interrupted. New
network work stops after the deadline and the existing subprocess timeout
still bounds worker processes.

Trusted provider APIs retain their separate pooled Requests transport,
explicit connect/read timeouts and response-size limits. The common monotonic
budget additionally checks provider results and streamed chunks; underlying
Requests/OS resolver calls may still block until their own timeout or return.
WHOIS, DNS query lifetimes, TLS-only probes and worker subprocess timeouts
retain their protocol-specific limits. A universal end-to-end backend hard
deadline, interrupting operating-system DNS, cancellation of worker processes
upon browser disconnect, and cache-wait cancellation are not claimed.

The browser guard covers fetch and JSON parsing together. TIMEOUT is an
unavailable outcome rather than a user cancellation, and a late response
cannot populate the report cache. The browser timeout does not by itself
terminate an active backend worker: Phase 4 handles worker lifecycle and
cancellation. No rate limiting has been added.
