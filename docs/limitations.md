# Scope, limitations and roadmap

[← README](../README.md)

## Scope and limitations

- Use SiteCheck responsibly for domains you own or are authorized to investigate, particularly for active HTTP checks. Respect provider terms, quotas, and site access policies.
- Missing data, timeouts, TLS validation failures, rate limits, and access restrictions are reported as limitations rather than proof that a target is secure.
- Domain discovery and reputation providers may return historical or incomplete data. Results can differ between providers and DNS resolvers.
- The server-side HTTP client is designed to restrict requests to permitted public network destinations. Content discovery uses the same destination checks, bounded response sizes, timeouts, and limited HTTPS redirects. These protections are not a security audit of SiteCheck itself.
- Cloud Storage Content Discovery currently reads the selected site's public HTML, respects robots policy, and follows only limited same-host HTTPS redirects. It does not execute JavaScript or perform bucket access tests.
- Wildcard DNS checks sample A/AAAA responses; they do not prove the absence of a wildcard for every name or record type. A dangling CNAME or NXDOMAIN is a potential configuration issue, not proof of an exploitable subdomain takeover.
- Network mapping reflects observed and verified DNS records; ASN, routing prefix, and hosting-provider data can be incomplete or change over time. Shared IP infrastructure does not establish common ownership.
- SPF, DKIM, and DMARC observations describe published DNS records, not complete mail authentication or signature validation.
- Client-Side Analysis inspects static HTML over HTTP or HTTPS using bounded same-host requests. Select HTTP explicitly for an HTTP-only endpoint; failed checks identify the stage (robots policy, retrieval, redirect, parsing or worker). The ordinary HTML check does not execute JavaScript, load external scripts or submit forms. Resource Integrity & Monitoring separately collects bounded script bytes and verifies SRI attributes; neither check reproduces browser runtime behavior.
- CORS checks sample two synthetic origins without credentials; they do not establish authenticated access or browser exploitability. Alt-Svc and HSTS preload observations are not protocol handshake tests.
- Public document checks stay on the chosen HTTPS hostname and port 443, follow a maximum of ten redirects per retrieval, and limit bodies to 256 KiB. Missing, unavailable or unrecognized documents are not vulnerabilities.
- TLS capability results cover one selected public address (IPv4 preferred when available) and the local TLS client's configuration. Each successful version reports one negotiated cipher, with four additional TLS 1.2 cipher probes when applicable; this is not a full cipher inventory. TLS verification failures and generic handshake failures remain inconclusive.
- Ranked findings are configuration observations, not CVSS scores or verified exploits. A zero finding count is not evidence that every check was run or that a website is secure.
- SiteCheck is a development and analysis tool, not a guarantee of website security.

## Roadmap

### Testing and setup

- [ ] Cover the cookie, CSP and CORS sections of the server-side export with tests.
- [ ] Add a browser end-to-end test: start an analysis, run a tab, export the report.
- [ ] Add Docker Compose to start the backend and frontend with one command.

### Script Threat Hunting

- [ ] Add a harmless local test page that exercises the client-side and threat hunting analyzers.
- [ ] Add more validated YARA rules and measure them with `backend/tools/evaluate_yara.py`.
- [ ] Classify benign and malicious JavaScript with machine learning, starting with dataset choice and evaluation.

### Before any public deployment

- [ ] Add centralized rate limiting.
- [ ] Add authentication.
- [ ] Restrict outgoing traffic with egress firewall rules and set container memory limits.
- [ ] Describe a production setup that serves the built frontend with its security headers and proxies `/api`.
