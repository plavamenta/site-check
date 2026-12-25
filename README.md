# SiteCheck

[![SiteCheck CI](https://github.com/plavamenta/site-check/actions/workflows/ci.yml/badge.svg)](https://github.com/plavamenta/site-check/actions/workflows/ci.yml)

SiteCheck is a web security and infrastructure analysis tool that brings domain intelligence, infrastructure discovery, network intelligence, reputation data, and server-side and client-side security observations together in a single dashboard.

It is built with **React and Vite** on the frontend and **Python and FastAPI** on the backend. SiteCheck is designed for security research, troubleshooting, and learning about publicly visible web infrastructure.

## Features

| Module | What it provides |
| --- | --- |
| **Domain Intelligence** | Domain registration through RDAP and RNIDS WHOIS fallback for .rs domains, TLS certificates, expiration indicators, Certificate Transparency history, historical DNS IP resolutions, DNS records, resolver comparison, DNSSEC, SPF, DKIM, DMARC, CAA and MX observations. |
| **Infrastructure Discovery** | Passive subdomain discovery with Subfinder, paginated snapshots, source and hostname filters, page or bulk DNS verification (15-name batches with progress and cancellation), wildcard A/AAAA detection, dangling CNAME indicators, hostname labels, paginated reverse IP lookup with optional current DNS verification, CDN/WAF indicators, and cloud storage references from DNS and public HTML (Amazon S3, Google Cloud Storage, Azure Blob, DigitalOcean Spaces, Cloudflare R2). |
| **Network Intelligence** | Root-domain IP addresses and hosting information, IP intelligence and privacy indicators, BGP prefix and origin ASN checks, and infrastructure mapping grouped by IP, prefix, ASN or provider. |
| **Reputation** | Existing reports from VirusTotal, AbuseIPDB, URLhaus, urlscan.io, and ThreatFox, with provider-specific event times and related indicator evidence; subject to provider availability and API quotas. |
| **Server-Side Analysis** | Ranked security findings and coverage, HTTP/HTTPS redirects (up to five redirects), security headers, cookie attributes, detailed CSP, cache and cross-origin policies, CORS and optional OPTIONS/preflight, information disclosure, technology indicators, HTTP/2 and HTTP/3 advertisements, HSTS preload status, standard public web documents, TLS version and negotiated cipher observations. |
| **Client-Side Analysis** | Static HTML analysis for a selected same-host URL, including script inventory, SRI attribute presence, external hosts, mixed content, forms, inline scripts, and observed HTML redirect indicators. |
| **Script Threat Hunting** | Dedicated client-side analysis workspace for future malicious JavaScript detection. Currently under development. |

### Domain history and expiration workflow

- **Domain Registration** and **SSL/TLS Certificates** show expiration indicators in their panel headings and details, using the dates already collected during analysis. Expiration within 30 days is a warning, within seven days is critical, and past expiration is marked explicitly. Missing dates remain unknown. The TLS heading summarizes the most severe finding across observed TLS endpoints, not just the selected endpoint. Indicators reflect the analysis time; there is no background monitoring or notification service.
- **Certificate Transparency History** performs an on-demand [crt.sh](https://crt.sh/) lookup of the original hostname and its descendants. It combines exact and descendant queries, deduplicates by crt.sh entry ID, and displays up to 200 recent matching certificate entries, issuers, logged DNS names, validity periods and source links. Precertificates and final certificates can have distinct IDs. Logged names are not a complete SAN extraction or proof of current DNS, ownership, certificate trust or deployment. No API key is required.
- **Historical DNS Resolutions** performs an on-demand [VirusTotal domain resolutions](https://docs.virustotal.com/reference/domain-resolutions) lookup for the original hostname, using the existing `VIRUSTOTAL_API_KEY`. It shows the first provider page (up to 40 observations), including IP addresses, observed dates and resolver information where available. Historical IPs are compared with the current DNS analysis; incomplete current DNS is distinguished from a nonmatch. This is passive A/AAAA resolution history, not a complete history of every DNS record type or a scan of historical addresses.
- Both history panels have search, filters, pagination, refresh, source and cache metadata. Incomplete, truncated or failed provider responses are explicitly labeled; successful empty results are not treated as failures. Lookups only run when requested, use bounded responses, and do not contact historical hosts or addresses directly. The original target remains unchanged when the infrastructure investigation scope changes.

History API endpoints: `GET /api/domain/{domain}/certificate-history` and `GET /api/domain/{domain}/dns-history`. Both use the standard response envelope with typed history data and accept `?refresh=true` to bypass their backend caches. Cache lifetimes are one hour for CT history and 20 minutes for DNS history.

### Infrastructure and network workflow

1. Open **Infrastructure Discovery** and discover subdomains. The investigation scope defaults to the input hostname, including only its descendants. For a nested hostname, select the registered domain explicitly to include sibling hosts. The scope selector uses an offline public suffix list including private suffixes to avoid broadening into shared provider namespaces. Narrow discovery uses recursive-capable Subfinder sources; coverage can differ from registered-domain discovery.
2. Discovery snapshots are searchable and paginated on the backend. The panel shows total discovered names, retained names, source counts, provider provenance and dynamic-name counts. Names without a relative `dynamic` DNS label are ordered first; **Hide dynamic hostnames** is an optional heuristic filter, not deletion. **Refresh discovery** runs a fresh Subfinder lookup. Search, provider filtering and pagination reuse the same snapshot rather than querying providers again.
3. Use **Verify page DNS** or **Verify all DNS / Verify matching DNS** for the current selection in batches of 15. Existing complete results are reused; a selection above 1,000 prompts for confirmation. DNS/CNAME/CDN evidence filters and manually added hosts use the **Collected / manual hosts** views, independently of discovery pagination. Discovery alone does not establish current IP addresses.
4. Open **Network Intelligence** to view the current scope-apex addresses, the original target and DNS-verified hosts in that scope. The two modules share an inventory for each scope; switching between scopes does not mix results. Domain, reputation, server-side and client-side analysis remain on the original target.
5. Run the available BGP and hosting checks for selected public IP addresses to enrich the network grouping.

The backend retains up to 50,000 unique in-scope hostnames per snapshot, with at most eight snapshots in the one-hour process-local cache. Reaching the retention cap is explicitly reported as `partial`; ordinary pagination does not imply truncation. `GET /api/subdomains/{domain}` accepts `page` (default 1), `page_size` (default 15, maximum 250), `search`, `provider`, `hide_dynamic`, `interesting`, `refresh` and `snapshot_id`. The response includes the snapshot identifier, total matching count, page metadata and source counts for the retained snapshot. Subsequent page requests must use the returned snapshot identifier to avoid mixing results; an expired, evicted or replaced snapshot returns HTTP 409 and requires explicit refresh. Source counts overlap when multiple providers report the same hostname. A successful Subfinder process does not guarantee every provider completed its lookup.

The collected DNS/CNAME results, manual hostnames, source attribution, BGP/hosting observations and selected investigation scope are saved in browser session storage and restored after reloading either workspace. The registered scope is validated again before use. Starting a new analysis clears the previous session, even for the same hostname. No passive Subfinder snapshot or API credentials are stored in the browser; restored findings are previous observations, not fresh checks. Browser storage is limited; if it is full or disabled, export important findings before reloading.

**Reverse IP Lookup** shows passive DNS records from VirusTotal, not proof of current hosting or ownership. Select an IP and click **Lookup**, then **Load more** to retrieve additional cursor-based pages (up to 25 provider pages of 40 records per lookup). Duplicate hostnames are merged using their latest observation. The provider record count is not a unique domain count. Results are displayed 15 at a time; **Verify DNS** or **Verify page DNS** compares current A/AAAA observations with the selected IP, and DNS failures remain inconclusive. Verification is optional and accepts only names from a cached page of the same IP. If the page expires, run the lookup again. These results are separate from the scoped inventory and are not persisted on browser reload. **Open analysis** opens a separate dashboard in a new browser tab, including for related domains outside the original scope.

Reverse IP endpoints: `GET /api/reverse-ip/{ip}` accepts an optional `cursor` returned as `data.next_cursor`. `POST /api/reverse-ip/{ip}/verify` accepts `{"hostnames": [...], "cursor": null}` for the first page, or the cursor used to retrieve the relevant page, with up to 15 hostnames. Provider pages are cached by IP and cursor for one hour; a failed continuation does not invalidate previously loaded evidence.

Only verified results already collected in the current analysis can populate the subdomain mapping. Unchecked routing information is not a routing failure; non-public addresses are not sent to public-IP enrichment providers.

Cloud storage references are not proof that a bucket exists, belongs to the target, or permits public access. Content discovery inspects public HTML; it does not enumerate guessed buckets, list objects, or download discovered bucket contents.

### Reputation workflow

After confirming that the indicators may be shared with the listed providers, run **Check Reputation** to retrieve existing VirusTotal, AbuseIPDB, URLhaus and urlscan.io reports. ThreatFox is not included in the combined lookup. Open the **ThreatFox** panel and click **Check domain** to run the optional read-only `search_ioc` query with exact matching on the original target hostname, or **Check IP** to look up a selected public IP discovered by the main reputation check (including matching IP:port IOCs). Both manual actions require consent. Configure the optional `THREATFOX_API_KEY` in `backend/.env` using an abuse.ch Auth-Key from [the authentication portal](https://auth.abuse.ch/). Without the key, ThreatFox is unavailable and the other providers continue working. The API (not the browser) uses the secret. No IOC is submitted, visited, or automatically queried against another provider.

The Intelligence Summary separates the provider event time from the SiteCheck lookup time (UTC). VirusTotal's last analysis time is not necessarily the last historical detection; AbuseIPDB reports, URLhaus listings, ThreatFox first/last-seen values and urlscan.io verdicts have distinct meanings. Latest listing/scan/IOC dates are calculated only from returned records; unknown dates remain unknown. Expired ThreatFox IOCs (older than its six-month retention window) are not available via its community API.

**Related Indicators** combines already collected evidence, groups identical defanged indicators by type, shows the provider and event time for each observation, and allows filtering. URLs in this view omit credentials, query parameters and fragments; URLs that differ only by omitted parameters are grouped. Historical IP relationships and shared infrastructure are not IP verdicts. No additional network requests or combined reputation score are used. ThreatFox accepts `GET /api/reputation/threatfox/{indicator}?refresh=true` for a validated hostname or public IP. Up to 100 provider records are inspected; invalid or unrelated results are reported as partial evidence. Each lookup has the same 20-minute cache policy as the existing reputation integrations. A provider response of `illegal_search_term` is reported as `blocked`, not as a negative result. The exact lookup may be refused even for a valid hostname; a separately selected public IP can still be checked.

### Server-side workflow

1. Open **Server-Side Analysis**, choose a same-host target URL and click **CHECK**. HTTP and HTTPS are separate entries; use the protocol buttons to change scheme without changing the path. Header and cookie analysis uses the selected entry's response, while redirect analysis compares both entries. HTTPS failures do not silently substitute an HTTP page.
2. Review the **Security Overview** findings ordered by severity. Click a finding or coverage entry to open the source panel.
3. Run GET CORS, OPTIONS/preflight, HSTS preload, public documents and TLS checks on demand. Completed observations update the overview; unchecked or failed analyses stay distinguishable.
4. Export the current findings, coverage and selected observations as JSON or CSV. Severity counts show a dash and export is disabled until usable evidence is collected.

Header assessment is conservative: HSTS accepts quoted or unquoted max-age and uses a one-year recommended baseline rather than treating every positive lifetime as adequate. Referrer-Policy evaluates the last recognized fallback token. Enforced CSP checks inspect effective script and object sources, broad sources, unsafe-inline/eval, default-src fallback and duplicate directives, including multiple enforced policies. Report-only CSP is not enforcement. Passing these checks is not a browser simulation, complete policy audit or proof against XSS. See [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797), [Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Referrer-Policy) and [CSP Level 3](https://www.w3.org/TR/CSP3/).

When a selected entry receives HTTP 403, the **Observed HTTP 403 Response Headers** panel displays the actual response's bounded header observations separately from normal page security assessment. Sensitive and unrecognized field values are withheld, and CSP nonces are masked. This does not change the blocked outcome or generate security findings from these fields.

The CSP directive matrix separates enforced and report-only policies, shows applicable source directives and distinguishes navigation directives (no default-src fallback) from fetch directives. Enforced frame-ancestors takes precedence over X-Frame-Options in modern browsers; potential conflicts are reviewed. Nonce/hash payloads are masked in the matrix.

The **Cache-Control & Cross-Origin Policies** panel reuses the collected response: cache directive syntax and freshness, shared/private caching and Set-Cookie coexistence, COOP, CORP and COEP (including observed COOP/COEP report-only fields). Missing optional policies and public caching are not automatically vulnerabilities. Header combinations alone do not establish runtime isolation or actual cache behavior.

The separate **Check OPTIONS / preflight** action uses the selected hostname, scheme and path. It sends a plain OPTIONS request and, when the first observation is complete, one OPTIONS request advertising a fixed synthetic origin, PUT and Content-Type. It never sends PUT, cookies, credentials or follows redirects. A positive sample describes advertised CORS prerequisites, not an authorized operation or vulnerability. The endpoint is `GET /api/server-side/cors-preflight/{domain}?path=/&scheme=https&refresh=false`.

The public documents check retrieves `/.well-known/security.txt` (falls back to `/security.txt` only on 404/410), `/robots.txt` and `/sitemap.xml`. It reports recognized documents, response failures and bounded samples of their published metadata. References are not fetched, and robots.txt is not authorization to access a resource. See [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116.html), [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309.html) and the [Sitemaps protocol](https://www.sitemaps.org/protocol.html).

TLS capabilities use a DNS-validated public address, SNI and certificate verification, with one handshake constrained to each of TLS 1.0, 1.1, 1.2 and 1.3. Results include the negotiated cipher for each successful version and up to four additional modern TLS 1.2 cipher-suite samples. TLS 1.0/1.1 are deprecated ([RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html)); a rejected version and an inconclusive connection are distinct. The check does not enumerate every cipher or probe every address.

### Export collected results

JSON and CSV exports are available directly below the
corresponding analysis tables:

- **Discovered Subdomains** — retained hostnames across all pages and filters, provider provenance, DNS verification,
  CNAME observations and delivery indicators. The export also preserves collected evidence from earlier pages or discovery snapshots.
- **ASN & Network Prefix Information** — routing information
  for the selected public IP address.
- **Infrastructure Mapping** — collected hostname-to-IP
  mappings, ASN, BGP prefix and provider information.
- **External Hosts** — observed hostnames, reference counts
  and resource types.
- **Security Overview** — severity-ranked findings,
  analysis coverage and collected security observations.

Exports are generated locally in the browser. Subdomain exports transfer cached snapshot pages on demand; no new external provider requests are made. If that snapshot is no longer available, refresh before exporting.
## Architecture

The React dashboard communicates with the FastAPI backend through a JSON API. During local development, Vite proxies requests under `/api` to the backend.

```text
Browser
  |
  v
React + Vite (localhost:5173)
  |  /api
  v
FastAPI + Uvicorn (127.0.0.1:8000)
  |
  +-- Domain and DNS services
  +-- Infrastructure discovery (Subfinder, Crawlee)
  +-- Network intelligence and routing information
  +-- Reputation provider integrations
  +-- Server-side HTTP/TLS analysis
  +-- Client-side static HTML analysis
```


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

| Cache | TTL | Capacity |
| --- | --- | --- |
| DNS resolver comparison (complete results with addresses) | 30 seconds | 128 |
| Reputation (per provider) | 20 minutes | 256 |
| Security headers, CORS, public documents, TLS capabilities (shared; namespaced keys) | 20 minutes | 256 |
| Subfinder discovery | 1 hour | 8 snapshots (up to 50,000 names each) |
| Reverse IP (VirusTotal) and RNIDS WHOIS (separate instances) | 1 hour | 256 each |
| IANA RDAP service registry (internal bootstrap list) | 24 hours | 1 |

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
│   └── workflows/
│       └── ci.yml
├── backend/
│   ├── main.py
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
│   │   └── server_side/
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
└── README.md
```

## Getting started

The commands below are intended for Linux (Ubuntu), the development environment used for this project.

### Prerequisites

- Git.
- Python 3.14 with virtual environment and pip support (the version used during development).
- Node.js 22.12 or later with npm. See the [Vite requirements](https://vite.dev/guide/).
- [Subfinder](https://github.com/projectdiscovery/subfinder) for subdomain discovery.
- Internet access for DNS lookups, HTTPS observations, and external API queries.
- API keys for the third-party services you want to use.

Crawlee and BeautifulSoup are installed through the backend requirements. Playwright and browser binaries are not needed for the current HTML discovery implementation.

### 1. Clone the repository

```bash
git clone https://github.com/plavamenta/site-check.git
cd site-check
```

### 2. Set up the backend

```bash
cd backend
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip check
```

If your Python 3.14 interpreter is named `python3`, use that command to create the virtual environment instead. Check the version with `python3 --version` first.

Create a local environment file from the committed template:

```bash
cp -n .env.example .env
chmod 600 .env
```

Edit `backend/.env` with your own credentials. Do not put secrets in frontend code, commit them to Git, or include them in screenshots or shared logs.

| Environment variable | Provider | Used by |
| --- | --- | --- |
| `IPINFO_TOKEN` | [IPinfo](https://ipinfo.io/) | IP location, ASN, and hosting information |
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://www.virustotal.com/) | Domain/URL reputation, reverse IP lookups and historical DNS resolutions |
| `PROXYCHECK_API_KEY` | [ProxyCheck](https://proxycheck.io/) | IP privacy and proxy/VPN indicators |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com/) | IP abuse reputation |
| `URLHAUS_API_KEY` | [URLhaus](https://urlhaus.abuse.ch/) | Malware-related URL reputation |
| `URLSCAN_API_KEY` | [urlscan.io](https://urlscan.io/) | Search for existing public scan reports |
| `THREATFOX_API_KEY` | [ThreatFox](https://threatfox.abuse.ch/api/) | Exact-match IOC searches for the target hostname or selected public IP |

Leave unused keys empty. The app can still start, but features depending on a missing key or an unavailable external service may return an error or no data. Provider quotas and account permissions affect which results are available. Running a lookup may share the queried domain, IP, or URL with the relevant provider.

### 3. Install and configure Subfinder

Download the Linux binary for your architecture from the [official Subfinder releases](https://github.com/projectdiscovery/subfinder/releases), extract the archive, and install the extracted executable in a directory on your PATH. For example, from the directory containing the extracted `subfinder` binary:

```bash
mkdir -p "$HOME/.local/bin"
install -m 0755 subfinder "$HOME/.local/bin/subfinder"
export PATH="$HOME/.local/bin:$PATH"
subfinder -version
```

To make that PATH change permanent, add the `export PATH` line to your shell startup file (for Bash, `~/.bashrc`).

Alternatively, if you have a supported recent Go installation:

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
export PATH="$HOME/go/bin:$PATH"
subfinder -version
```

SiteCheck looks for the executable on PATH, falling back to `~/.local/bin/subfinder`.

Run Subfinder to inspect the available sources and initialize its configuration:

```bash
subfinder -ls
```

SiteCheck passes this provider configuration path explicitly:

```text
~/.config/subfinder/provider-config.yaml
```

If the file was not created, make a minimal empty YAML configuration without overwriting an existing file:

```bash
mkdir -p "$HOME/.config/subfinder"
if [ ! -f "$HOME/.config/subfinder/provider-config.yaml" ]; then
  printf '{}\n' > "$HOME/.config/subfinder/provider-config.yaml"
fi
chmod 600 "$HOME/.config/subfinder/provider-config.yaml"
```

Edit that file to enable providers you have credentials for. For example, the following YAML illustrates the list format for two providers:

```yaml
virustotal:
  - "REPLACE_WITH_YOUR_VIRUSTOTAL_API_KEY"
securitytrails: []
```

Replace the placeholder with a valid key before use, or set the provider to an empty list if you do not have one. Preserve other existing provider entries. Providers without credentials may be skipped; you do not need keys for every source.

The Subfinder provider configuration is **separate** from `backend/.env`. If you want VirusTotal results from both SiteCheck's direct integration and Subfinder, configure the appropriate key in both places. Be aware of their shared provider quota if using the same account.

For more details, see the [official Subfinder installation and provider configuration guide](https://docs.projectdiscovery.io/opensource/subfinder/install).

### 4. Set up the frontend

From the repository root:

```bash
cd frontend
npm ci
```

### 5. Run SiteCheck

Start two terminals, each from the repository root.

**Terminal 1 — backend**

```bash
cd backend
source .venv/bin/activate
python -m uvicorn main:app --reload
```

**Terminal 2 — frontend**

```bash
cd frontend
npm run dev
```

Open **http://localhost:5173/** in your browser and enter a domain or URL.

The default backend address is `http://127.0.0.1:8000`. The interactive API schema is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

To check that the backend is responding:

```bash
curl -sS http://127.0.0.1:8000/api/status
```

If port 8000 or 5173 is already in use, stop the previous development server before launching another one. Keep the backend and frontend proxy ports consistent.

## Development

### Frontend checks

From `frontend/`:

```bash
npm test
npm run lint
npm run build
```

The production frontend build is written to `frontend/dist/`. A production deployment requires a suitable API routing configuration; the Vite development server is not intended for production hosting.

### Backend checks

From `backend/` with the virtual environment active:

```bash
python -m pip install -r requirements-dev.txt
python -m pip check
python -m pytest tests/ -q
python -c "from main import app; print('Backend OK')"
```

Regression tests exercise network validation, error handling, redirect handling, header analysis, discovery, client-side analysis, and related logic. External network operations are mocked where appropriate.

The GitHub Actions CI workflow runs backend dependency checks and pytest, and frontend unit tests, lint and production build checks. These checks complement, but do not replace, security review.

## Scope and limitations

- Use SiteCheck responsibly for domains you own or are authorized to investigate, particularly for active HTTP checks. Respect provider terms, quotas, and site access policies.
- Missing data, timeouts, TLS validation failures, rate limits, and access restrictions are reported as limitations rather than proof that a target is secure.
- Domain discovery and reputation providers may return historical or incomplete data. Results can differ between providers and DNS resolvers.
- The server-side HTTP client is designed to restrict requests to permitted public network destinations. Content discovery uses the same destination checks, bounded response sizes, timeouts, and limited HTTPS redirects. These protections are not a security audit of SiteCheck itself.
- Cloud Storage Content Discovery currently reads the selected site's public HTML, respects robots policy, and follows only limited same-host HTTPS redirects. It does not execute JavaScript or perform bucket access tests.
- Wildcard DNS checks sample A/AAAA responses; they do not prove the absence of a wildcard for every name or record type. A dangling CNAME or NXDOMAIN is a potential configuration issue, not proof of an exploitable subdomain takeover.
- Network mapping reflects observed and verified DNS records; ASN, routing prefix, and hosting-provider data can be incomplete or change over time. Shared IP infrastructure does not establish common ownership.
- SPF, DKIM, and DMARC observations describe published DNS records, not complete mail authentication or signature validation.
- Client-Side Analysis inspects static HTML over HTTP or HTTPS using bounded same-host requests. Select HTTP explicitly for an HTTP-only endpoint; failed checks identify the stage (robots policy, retrieval, redirect, parsing or worker). It does not execute JavaScript, load external scripts, verify their SRI hashes, submit forms, or reproduce runtime browser behavior.
- CORS checks sample two synthetic origins without credentials; they do not establish authenticated access or browser exploitability. Alt-Svc and HSTS preload observations are not protocol handshake tests.
- Public document checks stay on the chosen HTTPS hostname and port 443, follow a maximum of five redirects per retrieval, and limit bodies to 256 KiB. Missing, unavailable or unrecognized documents are not vulnerabilities.
- TLS capability results cover one selected public address (IPv4 preferred when available) and the local TLS client's configuration. Each successful version reports one negotiated cipher, with four additional TLS 1.2 cipher probes when applicable; this is not a full cipher inventory. TLS verification failures and generic handshake failures remain inconclusive.
- Ranked findings are configuration observations, not CVSS scores or verified exploits. A zero finding count is not evidence that every check was run or that a website is secure.
- SiteCheck is a development and analysis tool, not a guarantee of website security.

## Roadmap

- Extend regression-test coverage as modules evolve.
- Implement static JavaScript threat hunting, including obfuscation indicators, suspicious API usage and potentially malicious script behavior.
- Add centralized rate limiting and operational safeguards before any public deployment.

