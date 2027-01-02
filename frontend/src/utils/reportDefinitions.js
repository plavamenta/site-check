import { inheritObservationOrder } from './analysisRequestIdentity.js'
import { parseAnalysisTarget } from './analysisTarget.js'
import { buildSecurityFindings } from './securityFindings.js'
import { webSectionStatus } from './webSectionStatus.js'

export const SUBDOMAIN_LIMITS = [15, 50, 100, 250, 500, 1000]
export const DNS_CHECK_LIMITS = [15, 50, 100]
export const validLimit = (value, allowed) => allowed.includes(value) ? value : 15
export const enc = encodeURIComponent
export const pick = (object, keys) => Object.fromEntries(keys.filter(key => object?.[key] !== undefined).map(key => [key, object[key]]))
const fields = (...keys) => report => pick(report, keys)
export const array = value => Array.isArray(value) ? value : []
export const urls = {
  domain: c => '/api/domain/' + enc(c.domain),
  scoped: c => '/api/domain/' + enc(c.scope),
  addresses: c => '/api/discovery/' + enc(c.scope),
  targetAddresses: c => '/api/discovery/' + enc(c.domain),
  subdomains: (c, page = 1, snapshot = null) => '/api/subdomains/' + enc(c.scope) + '?' + new URLSearchParams({
    page, page_size: Math.min(c.discoveryLimit || 15, 250), hide_dynamic: true,
    ...(snapshot ? { snapshot_id: snapshot } : {})
  }),
  headers: c => '/api/server-side/headers/' + enc(c.domain) + '?' + c.query,
  html: c => '/api/client-side/' + enc(c.domain) + '?' + c.query,
  scripts: c => '/api/threat-hunting/scripts/' + enc(c.domain) + '?' + c.query + '&include_third_party=false'
}
const page = (route, c) => '/api/server-side/' + route + '/' + enc(c.domain) + '?' + c.query
const domainRoute = (route, c) => '/api/' + route + '/' + enc(c.domain)
const scopedRoute = (route, c) => '/api/' + route + '/' + enc(c.scope)
const providers = (route, c) => '/api/reputation/' + route + '/' + enc(c.domain)

const row = (id, label, url, project, options = {}) => ({ id, label, url, project, ...options })
const ipRow = (id, label, prefix, project, options = {}) => row(id, label, null, project, { ipPrefix: prefix, ...options })
const certs = r => ({ endpoints: array(r.endpoints).map(e => ({ ip: e.ip, ...pick(e, ['ip_version', 'sources']), ssl: pick(e.ssl, ['status', 'valid', 'certificate_present', 'connected_ip', 'subject', 'subject_dn', 'issuer', 'issuer_dn', 'valid_from', 'expiration_date', 'days_remaining', 'expired', 'not_yet_valid', 'self_issued', 'alternative_names', 'serial_number', 'signature_algorithm', 'fingerprint_sha256', 'tls_version', 'cipher', 'metadata_verified', 'metadata_error', 'verification_code', 'verification_reason', 'verification_error', 'error']) })) })
const network = fields('domain', 'ipv4', 'ipv6', 'public_addresses', 'hosting', 'dns_address_status', 'endpoints', 'tls_summary', 'total_ips', 'analyzed_ips', 'analysis_limit', 'truncated')
const rep = fields('status', 'kind', 'target', 'indicator', 'ip', 'provider_status', 'reputation', 'votes', 'categories', 'tags', 'engines', 'stats', 'total_engines', 'last_analysis_date', 'final_url',
  'abuse_confidence_score', 'total_reports', 'distinct_reporters', 'reporting_days', 'reports', 'last_reported_at', 'country', 'isp', 'usage_type', 'is_tor', 'is_whitelisted',
  'urls', 'url_count', 'online_count', 'offline_count', 'unknown_count', 'blacklists', 'first_seen',
  'scans', 'latest_scan', 'total_scans', 'total_capped', 'malicious_count', 'not_flagged_count', 'returned_count', 'search_date_limit_days', 'iocs', 'skipped_count', 'truncated')
const headers = r => ({
  ...pick(r, ['http_status', 'response_scheme', 'requested_path', 'requested_scheme', 'url', 'connected_ip', 'access_status', 'is_redirect', 'summary', 'analysis_warning']),
  security_headers: array(r.security_headers).map(h => pick(h, ['name', 'status', 'assessment', 'description', 'findings', 'policies'])),
  cookies: array(r.cookie_security?.cookies).map(c => pick(c, ['name', 'domain', 'path', 'status', 'secure', 'http_only', 'same_site', 'expired', 'findings', 'recommendations', 'type', 'purpose', 'host_only', 'domain_matches_host', 'https_response', 'expires', 'max_age', 'invalid_expires', 'invalid_max_age', 'invalid_path', 'path_explicit_root', 'prefix', 'prefix_status', 'prefix_requirements_missing', 'partitioned', 'expiry_source', 'duplicate_attributes', 'path_source'])),
  unparsed_count: r.cookie_security?.unparsed_count,
  blocked_response: r.blocked_response_headers ? '403 headers observed; not evaluated as normal-page headers' : undefined,
  findings: buildSecurityFindings(r).filter(f => ['headers', 'cookies'].includes(f.panel))
})
const scriptEvidence = r => ({ ...pick(r, ['page_url', 'http_status', 'include_third_party', 'truncated', 'summary']), scripts: array(r.scripts).map(s => pick(s, ['index', 'kind', 'script_type', 'scope', 'hostname', 'url', 'final_url', 'sha256', 'hash_basis', 'size_bytes', 'status', 'reason', 'occurrences'])) })
const html = (...keys) => r => ({ ...pick(r, ['page_url', 'http_status', 'final_protocol', 'redirect_count', 'https_downgrade', 'truncated', 'note']), ...pick(r, keys) })
const aggregate = (r, key) => ({ [key]: r[key],
  ...(['ast', 'obfuscation', 'local_network', 'yara', 'ioc'].includes(key) ? { scripts: array(r.scripts).map(script => ({ ...pick(script, ['index', 'sha256', 'url', 'scope', 'status']), [key]: script[key] })) } : {})
})
const group = (tab, label, items) => ({ tab, label, items: items.map(item => ({ ...item, tab })) })

// One entry per independently selectable report output. Shared routes are
// fetched once, then projected into the selected sections only.
export const REPORT_GROUPS = [
  group('general', 'Domain Intelligence', [
    row('registration', 'Domain registration', urls.domain, r => ({ registration: pick(r.registration, ['registered_domain', 'registrar', 'registration_date', 'expiration_date', 'last_updated', 'domain_age', 'domain_status', 'registration_source', 'rdap_server', 'whois_server', 'error']) })),
    row('tls', 'TLS certificates', urls.domain, certs),
    row('ct', 'Certificate Transparency', c => urls.domain(c) + '/certificate-history', fields('certificates', 'total_observed', 'unique_names', 'unique_issuers', 'queries_completed', 'queries_expected', 'truncated')),
    row('dns-comparison', 'DNS resolver comparison', c => domainRoute('dns-comparison', c), fields('domain', 'resolvers', 'unique_ipv4', 'unique_ipv6', 'different_responses')),
    row('dns', 'DNS records', c => domainRoute('dns-records', c), fields('resolver_name', 'records')),
    row('history', 'DNS history', c => urls.domain(c) + '/dns-history', fields('resolutions', 'total_returned', 'provider_total', 'unique_ips', 'potentially_truncated', 'malformed_count')),
    row('dns-security', 'DNS security', c => domainRoute('dns-security', c), fields('dnssec', 'spf', 'dmarc', 'dkim', 'caa', 'mx'))
  ]),
  group('discovery', 'Infrastructure Discovery', [
    row('addresses', 'Public IP discovery', urls.addresses, fields('public_addresses', 'resolution_status')),
    row('subfinder', 'Subfinder discovery', urls.subdomains, fields('domain', 'registered_domain', 'total_found', 'retained_count', 'total_matching', 'dynamic_count', 'source_counts', 'requested_limit', 'included_count', 'subdomains', 'details', 'truncated'), { operation: 'subdomains' }),
    row('verification', 'DNS verification', null, fields('requested_limit', 'attempted_count', 'total_checked', 'results'), { operation: 'verify' }),
    row('wildcard', 'Wildcard DNS', c => scopedRoute('wildcard-dns', c), fields('status', 'signature', 'resolvers', 'note')),
    row('cname', 'CNAME inspection', null, fields('hostname', 'status', 'cname_chain', 'terminal', 'resolvers', 'severity', 'note'), { operation: 'cname' }),
    ipRow('reverse', 'Reverse IP (first page)', '/api/reverse-ip/', fields('ip', 'total_found', 'total_records', 'domains', 'resolutions', 'potentially_truncated', 'skipped_records')),
    row('storage-dns', 'Cloud storage DNS', c => scopedRoute('cloud-storage', c), fields('hostname', 'status', 'access_status', 'references', 'cname_chain', 'note')),
    row('storage-content', 'Cloud storage content', c => scopedRoute('cloud-storage', c) + '/content', fields('hostname', 'status', 'access_status', 'references', 'http_status', 'redirect_count', 'truncated', 'note'))
  ]),
  group('network', 'Network Intelligence', [
    row('base', 'Network & IP details', urls.scoped, network),
    row('mapping', 'Infrastructure mapping (collected DNS evidence)', null, null, { operation: 'mapping' }),
    ipRow('bgp', 'BGP routing', '/api/network/bgp/', fields('ip', 'origin_asns', 'prefix', 'prefix_length', 'address_family', 'address_count', 'status')),
    ipRow('hosting', 'IP hosting enrichment', '/api/network/hosting/', fields('ip', 'asn', 'provider')),
    ipRow('privacy', 'IP privacy', '/api/ip-privacy/', fields('ip', 'proxy', 'vpn', 'tor', 'hosting', 'risk', 'confidence', 'is_anonymous', 'residential_proxy', 'service', 'first_seen', 'last_seen'))
  ]),
  group('reputation', 'Reputation', [
    row('virustotal-domain', 'VirusTotal domain', c => providers('virustotal', c), rep, { external: true }),
    row('virustotal-url', 'VirusTotal URL', c => providers('virustotal', c) + '?' + new URLSearchParams({ url: c.targetURL }), rep, { external: true }),
    ipRow('abuse', 'AbuseIPDB', '/api/reputation/abuseipdb/', rep, { external: true, targetIP: true }),
    row('urlhaus', 'URLhaus', c => providers('urlhaus', c), rep, { external: true }),
    row('urlscan', 'urlscan.io', c => providers('urlscan', c), rep, { external: true }),
    row('threatfox', 'ThreatFox domain (optional)', c => providers('threatfox', c), rep, { external: true, optional: true }),
    ipRow('threatfox-ip', 'ThreatFox IP (optional)', '/api/reputation/threatfox/', rep, { external: true, targetIP: true, optional: true })
  ]),
  group('server-side', 'Server-Side Analysis', [
    row('headers', 'Security headers, cookies & CSP', urls.headers, headers),
    row('redirects', 'HTTPS & redirects', urls.headers, r => ({ https_redirects: r.https_redirects, findings: buildSecurityFindings(r).filter(f => f.panel === 'redirects') })),
    row('policies', 'Cache-Control & cross-origin policies', urls.headers, fields('response_policies')),
    row('information', 'Information disclosure & HTTP protocols', urls.headers, r => ({ response_insights: r.response_insights, findings: buildSecurityFindings(r).filter(f => f.panel === 'information') })),
    row('cors', 'GET CORS', c => page('cors', c), fields('status', 'probes', 'findings')),
    row('preflight', 'OPTIONS / preflight (optional)', c => page('cors-preflight', c), fields('status', 'origin', 'requested_method', 'requested_header', 'probes'), { optional: true }),
    row('preload', 'HSTS preload', c => domainRoute('server-side/hsts-preload', c), fields('status', 'preloaded_domain', 'domain', 'error')),
    row('documents', 'Public web documents', c => domainRoute('server-side/public-documents', c), r => ({ documents: r.documents, findings: buildSecurityFindings(null, { documents: r }) })),
    row('tls', 'TLS capabilities', c => domainRoute('server-side/tls-capabilities', c), r => ({ ...pick(r, ['connected_ip', 'port', 'versions', 'cipher_samples', 'status']), findings: buildSecurityFindings(null, { tls: r }) }))
  ]),
  group('client-side', 'Client-Side Analysis', [
    row('html', 'Scripts, inline events & SRI', urls.html, html('summary', 'scripts', 'event_handlers')),
    row('dependencies', 'Third-party dependencies & library hints', urls.html, html('dependencies', 'libraries', 'summary')),
    row('resources', 'External resources & mixed content', urls.html, html('external_hosts', 'mixed_content', 'summary')),
    row('forms', 'Forms & external actions', urls.html, html('forms', 'summary')),
    row('iframes', 'External iframes', urls.html, html('iframes')),
    row('websockets', 'WebSocket references', urls.html, html('websockets')),
    row('tracking', 'Tracking & analytics', urls.html, html('tracking')),
    row('redirects', 'Client-side redirects', urls.html, html('meta_refresh')),
    row('resource-intelligence', 'Resource integrity, monitoring & worker references', c => '/api/client-side/resources/' + enc(c.domain) + '?' + c.query,
      fields('page_url', 'http_status', 'include_third_party', 'inventory_complete', 'summary', 'scripts', 'external_resources', 'dependencies', 'advisories', 'service_workers', 'service_worker_status'), { optional: true })
  ]),
  group('threat-hunting', 'Script Threat Hunting', [
    row('inventory', 'Script inventory & SHA-256', urls.scripts, scriptEvidence),
    row('local-network', 'Local network references', urls.scripts, r => aggregate(r, 'local_network')),
    row('static-analysis', 'JavaScript AST analysis', urls.scripts, r => aggregate(r, 'ast')),
    row('obfuscation', 'Obfuscation analysis', urls.scripts, r => aggregate(r, 'obfuscation')),
    row('yara', 'YARA detections', urls.scripts, r => aggregate(r, 'yara')),
    row('threat-findings', 'Threat findings', urls.scripts, r => aggregate(r, 'threat_findings')),
    row('ioc-extraction', 'IOC extraction', urls.scripts, r => aggregate(r, 'ioc')),
    row('ioc-reputation', 'Saved manual IOC reputation evidence', null, null, { operation: 'manual', optional: true })
  ])
]
export const ALL_REPORT_ITEMS = REPORT_GROUPS.flatMap(g => g.items).map(item => ({ ...item, key: item.tab + ':' + item.id }))
// A few fast checks of the domain and the page. No reputation provider is
// contacted; these sections share four backend requests.
export const QUICK_SCAN = ['general:registration', 'general:tls', 'general:dns-security',
  'server-side:headers', 'server-side:redirects', 'server-side:policies', 'server-side:information',
  ...ALL_REPORT_ITEMS.filter(i => i.tab === 'client-side' && !i.optional).map(i => i.key)]
export const TEMPLATES = {
  'Quick Security Assessment': QUICK_SCAN,
  'Infrastructure Reconnaissance': ALL_REPORT_ITEMS.filter(i => ['general', 'discovery', 'network'].includes(i.tab) && !i.optional).map(i => i.key),
  'Threat Hunting Report': ALL_REPORT_ITEMS.filter(i => ['threat-hunting', 'client-side'].includes(i.tab) && !i.optional).map(i => i.key),
  'Full Website Assessment': ALL_REPORT_ITEMS.filter(i => !i.optional).map(i => i.key),
  'Custom Report': []
}
export function reportContext(domain, scope, targetURL, extra = {}) {
  const target = parseAnalysisTarget(targetURL)
  if (target.hostname !== domain) throw new Error('Report URL must belong to the target hostname.')
  const url = new URL(target.targetURL)
  return { ...extra, subdomainLimit: validLimit(extra.subdomainLimit, SUBDOMAIN_LIMITS),
    dnsCheckLimit: validLimit(extra.dnsCheckLimit, DNS_CHECK_LIMITS), domain, scope, targetURL: target.targetURL, omittedQuery: target.omittedQuery, omittedFragment: target.omittedFragment, query: new URLSearchParams({ path: url.pathname, scheme: url.protocol.slice(0, -1) }).toString() }
}

const sensitive = /^(raw.*|.*_raw|body|html|source_code|script_content|snippet|sample|matched_data|matched_string|match_data|content|cookie_value|set-cookie|authorization|password|token|api[_-]?key|snapshot_id|next_cursor|request_headers|response_headers|headers|nonce|secret)$/i
// Export bounded evidence, not raw provider responses or executable content.
export const EXPORT_LIMIT_WARNING = 'Some evidence was omitted from this section because the report export size limits were reached.'
export function safeEvidence(value, depth = 0, largeDiscovery = false, bounds = null) {
  if (value === undefined) return undefined
  if (typeof value === 'string') {
    if (bounds && value.length > 1000) bounds.truncated = true
    return value.slice(0, 1000).replace(/(?:https?|hxxps?|wss?):\/\/[^\s"'<>]+/gi, text => {
      try {
        const defanged = /^hxxp/i.test(text) || text.includes('[.]')
        const url = new URL(text.replace(/^hxxp/i, 'http').replaceAll('[.]', '.'))
        url.username = ''; url.password = ''; url.search = ''; url.hash = ''
        return defanged ? url.href.replace(/^http/i, 'hxxp').replaceAll('.', '[.]') : url.href
      } catch { return '[URL omitted]' }
    })
  }
  if (value === null || typeof value !== 'object') return value
  if (depth > 9) { if (bounds) bounds.truncated = true; return undefined }
  if (Array.isArray(value)) {
    const limit = largeDiscovery ? 1000 : 100
    if (bounds && value.length > limit) bounds.truncated = true
    return value.slice(0, limit).map(item => safeEvidence(item, depth + 1, largeDiscovery, bounds))
  }
  const entries = Object.entries(value).filter(([key]) => !sensitive.test(key))
  const limit = largeDiscovery ? 1000 : 150
  if (bounds && entries.length > limit) bounds.truncated = true
  return Object.fromEntries(entries.slice(0, limit)
    .map(([key, val]) => [key, safeEvidence(val, depth + 1, largeDiscovery, bounds)]))
}

// Analysis identity is metadata, not a sampled evidence string. Supported page
// targets can contain paths of up to 2,048 characters. Strip privacy-sensitive
// URL components but preserve that exact path for identity comparisons.
export function safeReportTarget(value) {
  if (typeof value !== 'string') return value
  try {
    const parsed = new URL(value)
    if (['http:', 'https:'].includes(parsed.protocol)) {
      parsed.username = ''; parsed.password = ''; parsed.search = ''; parsed.hash = ''
      return parsed.href
    }
  } catch { /* hostname, IP, or other non-URL indicator */ }
  return safeEvidence(value)
}

export const usable = r => ['ok', 'partial', 'no_data'].includes(r?.api?.status)
// Say why a section of a shared response is empty, when the backend says so.
function sectionReason(item, raw) {
  if (item.key === 'general:registration') return raw.registration?.error && 'Registration lookup: ' + raw.registration.error
  if (item.key === 'general:tls') return array(raw.endpoints).map(e => e.ssl?.error).find(Boolean) || 'No certificate could be read from the sampled addresses.'
  return null
}
function registrationStatus(registration) {
  if (registration?.error) return 'unavailable'
  return registration?.registration_date || registration?.expiration_date || registration?.registrar ? 'ok' : 'unavailable'
}
export function tlsStatus(endpoints) {
  const all = array(endpoints)
  const certificates = all.filter(e => e.ssl?.certificate_present || e.ssl?.fingerprint_sha256 || e.ssl?.expiration_date)
  if (!certificates.length) return 'unavailable'
  return certificates.length === all.length && certificates.every(e => typeof e.ssl.valid === 'boolean') ? 'ok' : 'partial'
}
export function projectResult(item, raw, reused = false) {
  const api = raw.api
  const bounds = { truncated: false }
  let data = safeEvidence(item.project(raw), 0, item.operation === 'subdomains', bounds)
  if (item.operation === 'subdomains' && Array.isArray(data?.subdomains)) {
    // Hostnames are data keys, not secret-field names; keep their provenance.
    data.details = Object.fromEntries(data.subdomains.map(name => [name, safeEvidence(array(raw.details?.[name]), 0, false, bounds)]))
  }
  let status = api.status
  let warnings = [...api.warnings]
  const nestedKey = ({ 'local-network': 'local_network', 'static-analysis': 'ast', obfuscation: 'obfuscation', yara: 'yara', 'threat-findings': 'threat_findings', 'ioc-extraction': 'ioc' })[item.id]
  if (item.tab === 'threat-hunting' && nestedKey && usable(raw)) {
    const inner = raw[nestedKey]?.status
    if (['ok', 'partial', 'no_data', 'unavailable', 'blocked', 'rate_limited', 'error'].includes(inner)) status = inner === 'ok' && api.status === 'partial' ? 'partial' : inner
  }
  if (item.tab === 'general' && ['registration', 'tls'].includes(item.id) && usable(raw)) {
    status = item.id === 'registration' ? registrationStatus(raw.registration) : tlsStatus(raw.endpoints)
    // Warnings about other lookups in the same response do not describe this section.
    warnings = status === 'ok' ? [] : warnings
  }
  if (item.tab === 'client-side' || item.tab === 'server-side') {
    status = webSectionStatus(item.tab, item.id, raw)
  }
  if (['ok', 'partial'].includes(api.status) && !Object.values(data || {}).some(value => value !== undefined && value !== null)) {
    status = 'unavailable'
    warnings.push('The selected fields were not returned.')
    data = {}
  }
  if (item.operation === 'subdomains' && !usable(raw)) data = {}
  if (bounds.truncated) warnings = [EXPORT_LIMIT_WARNING, ...warnings]
  // Preserve the provider envelope even if a section projection lacks data.
  const error = ['unavailable','blocked','rate_limited','error','cancelled'].includes(status)
    ? api.error || { code: 'SECTION_UNAVAILABLE', message: sectionReason(item, raw) || 'Selected evidence unavailable.' } : null
  return inheritObservationOrder(raw, {
    key: item.key, tab: item.tab, label: item.label, status, target: safeReportTarget(api.target), source: api.source,
    checked_at: api.checked_at, cached: api.cached, reused, provider_status: api.status, warnings: safeEvidence(warnings),
    error: safeEvidence(error), data
  })
}
export function unavailable(item, target, message, status = 'unavailable') {
  return { key: item.key, tab: item.tab, label: item.label, status, target, source: 'Report Builder', checked_at: null,
    cached: null, warnings: [], error: { code: status.toUpperCase(), message: safeEvidence(message) }, data: {} }
}
