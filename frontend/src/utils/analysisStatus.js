import { needsRetry, statusReason } from './retry.js'
// UI coverage reflects checks, never a reputation or safety verdict.
export const CHECKS = {
  general: [
    ['registration', 'Domain registration', 'domain-registration'],
    ['tls', 'TLS certificates', 'domain-tls'],
    ['ct', 'Certificate Transparency', 'domain-ct'],
    ['dns', 'DNS records', 'domain-dns'],
    ['dns-comparison', 'DNS resolver comparison', 'domain-dns-comparison'],
    ['history', 'DNS history', 'domain-history'],
    ['dns-security', 'DNS security', 'domain-dns-security']
  ],
  discovery: [
    ['addresses', 'Public IP discovery', 'discovery-reverse'],
    ['subfinder', 'Subfinder discovery', 'discovery-subdomains'],
    ['verification', 'DNS verification', 'discovery-subdomains'],
    ['wildcard', 'Wildcard DNS', 'discovery-subdomains'],
    ['cname', 'CNAME inspection', 'discovery-subdomains'],
    ['reverse', 'Reverse IP', 'discovery-reverse'],
    ['storage-dns', 'Cloud storage DNS', 'discovery-storage'],
    ['storage-content', 'Cloud storage content', 'discovery-storage']
  ],
  network: [
    ['base', 'Network & IP details', 'network-details'],
    ['mapping', 'Infrastructure mapping', 'network-mapping'],
    ['bgp', 'BGP routing', 'network-bgp'],
    ['hosting', 'IP hosting enrichment', 'network-mapping'],
    ['privacy', 'IP privacy', 'network-privacy']
  ],
  reputation: [
    ['virustotal-domain', 'VirusTotal domain', 'rep-virustotal'], ['virustotal-url', 'VirusTotal URL', 'rep-virustotal'],
    ['abuse', 'AbuseIPDB', 'rep-abuseipdb'], ['urlhaus', 'URLhaus', 'rep-urlhaus'], ['urlscan', 'urlscan.io', 'rep-urlscan'],
    ['threatfox', 'ThreatFox domain', 'rep-threatfox'], ['threatfox-ip', 'ThreatFox IP', 'rep-threatfox']
  ],
  'server-side': [
    ['headers', 'Security headers, cookies & CSP', 'web-panel-headers'], ['redirects', 'HTTPS & redirects', 'web-panel-redirects'],
    ['policies', 'Cache & cross-origin policies', 'web-panel-policies'], ['information', 'Information disclosure & HTTP protocols', 'web-panel-information'],
    ['cors', 'GET CORS', 'web-panel-cors'],
    ['preflight', 'OPTIONS / preflight', 'web-panel-cors'], ['preload', 'HSTS preload', 'web-panel-protocols'],
    ['documents', 'Public web documents', 'web-panel-documents'], ['tls', 'TLS capabilities', 'web-panel-tls']
  ],
  'client-side': [
    ['html', 'Scripts, inline events & SRI', 'client-scripts'],
    ['dependencies', 'Third-party dependencies & library hints', 'client-dependencies'],
    ['resources', 'External resources & mixed content', 'client-hosts'],
    ['forms', 'Forms & external actions', 'client-forms'],
    ['iframes', 'External iframes', 'client-iframes'],
    ['websockets', 'WebSocket references', 'client-websockets'],
    ['tracking', 'Tracking & analytics', 'client-tracking'],
    ['redirects', 'Client-side redirects', 'client-redirects'],
    ['resource-intelligence', 'Resource integrity & monitoring', 'client-resource-intelligence']
  ],
  'threat-hunting': [['inventory', 'Script collection', 'script-inventory'],
    ['local-network', 'Local network references', 'local-network-references'],
    ['static-analysis', 'JavaScript AST analysis', 'javascript-ast-analysis'],
    ['obfuscation', 'Obfuscation analysis', 'obfuscation-analysis'], ['yara', 'YARA detection', 'yara-detection'],
    ['threat-findings', 'Threat findings', 'threat-findings'],
    ['ioc-extraction', 'IOC extraction', 'ioc-extraction'], ['ioc-reputation', 'IOC reputation', 'ioc-reputation'], ['ml', 'ML classification']]
}

// Never required for a module to count as completed.
export const OPTIONAL_CHECKS = new Set(['reputation:threatfox', 'reputation:threatfox-ip', 'server-side:preflight',
  'client-side:resource-intelligence', 'threat-hunting:ioc-reputation'])

export const STATUS_LABELS = {
  not_checked: 'Not started', checking: 'Running', observed: 'Completed',
  no_data: 'No data', partial: 'Partial', blocked: 'Blocked',
  rate_limited: 'Rate limited', unavailable: 'Unavailable', error: 'Failed',
  started: 'Partly run', not_available: 'Not available'
}
const USABLE = new Set(['observed', 'no_data'])
const FAILED = new Set(['blocked', 'rate_limited', 'unavailable', 'error'])
const API = { ok: 'observed', partial: 'partial', no_data: 'no_data', blocked: 'blocked',
  rate_limited: 'rate_limited', unavailable: 'unavailable', error: 'error' }

export function reportStatus(report, { loading = false, error = null, failure = null } = {}) {
  if (loading) return 'checking'
  const status = report?.api?.status || report?.status
  const issue = failure || error
  if (issue) {
    if (report && ['observed', 'no_data', 'partial'].includes(reportStatus(report))) return 'partial'
    return FAILED.has(issue.apiStatus) ? issue.apiStatus : FAILED.has(status) ? API[status] : 'error'
  }
  if (FAILED.has(status)) return API[status]
  if (!report) return 'not_checked'
  if (Object.hasOwn(API, status)) return API[status]
  if (['observed', 'found', 'present', 'preloaded', 'pending', 'potential_dangling', 'target_exists'].includes(status)) return 'observed'
  if (['not_observed', 'no_reference', 'no_cname', 'hostname_not_found', 'not_found', 'missing'].includes(status)) return 'no_data'
  if (['incomplete', 'inconclusive'].includes(status)) return 'partial'
  return report.error ? 'error' : 'unavailable'
}

export function lastAnalysisTime(...values) {
  return values.flat(Infinity).reduce((latest, value) => {
    if (typeof value !== 'string' || !Number.isFinite(Date.parse(value))) return latest
    return !latest || Date.parse(value) > Date.parse(latest) ? value : latest
  }, null)
}
export function reportTime(report) {
  return lastAnalysisTime(report?.api?.checked_at, report?.checked_at)
}

export function analysisCheckSnapshot(report, options = {}) {
  const status = options.status ?? reportStatus(report, options)
  return {
    status,
    checkedAt: options.checkedAt ?? reportTime(report),
    detail: options.detail ?? null,
    findingsJSON: JSON.stringify(options.findings || []),
    cached: options.cached ?? report?.api?.cached ?? report?.cached ?? null,
    target: options.target ?? report?.api?.target ?? null,
    reason: needsRetry(status) ? options.reason ?? statusReason(status, {
      report, error: options.failure || options.error
    }) : null
  }
}

export function summarizeChecks(rows) {
  const total = rows.filter(row => row.status !== 'not_available').length
  const observed = rows.filter(row => USABLE.has(row.status)).length
  const incomplete = rows.filter(row => row.status === 'partial' || FAILED.has(row.status)).length
  const pending = rows.filter(row => row.status === 'checking').length
  const unchecked = rows.filter(row => row.status === 'not_checked').length
  const started = rows.filter(row => row.status === 'started').length
  const run = observed + incomplete + pending + started
  const attempted = run > 0
  let status = 'not_checked'
  if (pending) status = 'checking'
  else if (incomplete && (observed || started || rows.some(row => row.status === 'partial'))) status = 'partial'
  else if (incomplete) {
    const failures = rows.filter(row => FAILED.has(row.status))
    status = failures.every(row => row.status === failures[0].status) ? failures[0].status : 'error'
  } else if (observed || started) {
    // Neutral until every required check has run; green is reserved for that.
    const waiting = started || rows.some(row => row.status === 'not_checked' && !row.optional)
    status = waiting ? 'started' : rows.some(row => row.status === 'observed') ? 'observed' : 'no_data'
  } else if (rows.length && rows.every(row => row.status === 'not_available')) status = 'not_available'
  return { status, attempted, total, run, observed, incomplete, pending, unchecked, started,
    lastChecked: lastAnalysisTime(rows.map(row => row.checkedAt)) }
}
export const startedLabel = summary => summary.status === 'started' ? 'Started ' + summary.run + ' of ' + summary.total : undefined

// Report rows carry backend statuses; count them with the same vocabulary.
export const countResults = results => summarizeChecks(results.map(row => ({
  status: row.status === 'cancelled' ? 'error' : reportStatus({ status: row.status }) })))

// Words instead of "13 / 52": checks that never ran must not read as failures.
export function countsLabel({ observed, incomplete, unchecked, pending, started }) {
  const ran = observed || incomplete || pending || started
  return [[observed, 'completed', ran], [pending, 'running'], [started, 'partly run'], [incomplete, 'incomplete'], [unchecked, 'not started']]
    .filter(([count, , keep]) => count || keep).map(([count, label]) => count + ' ' + label).join(', ')
}

export function tabCoverage(tab, registered = {}) {
  return (CHECKS[tab] || []).map(([id, label, panel]) => ({
    id, label, panel, status: tab === 'threat-hunting' && id === 'ml' ? 'not_available' : 'not_checked',
    optional: OPTIONAL_CHECKS.has(tab + ':' + id),
    ...registered[id]
  }))
}

// Physical panels may share one analytical section. They do not add to the
// coverage denominator or trigger additional requests.
const PANEL_ALIASES = {
  'web-panel-cookies': 'web-panel-headers',
  'web-panel-blocked-headers': 'web-panel-headers',
  'client-handlers': 'client-scripts',
  'client-libraries': 'client-dependencies',
  'client-mixed': 'client-hosts'
}
export function panelCoverage(anchor, checks) {
  if (!anchor) return []
  if (anchor === 'web-panel-overview') return tabCoverage('server-side', checks['server-side'])
  if (anchor === 'client-results') return tabCoverage('client-side', checks['client-side'])
  const panel = PANEL_ALIASES[anchor] || anchor
  return Object.keys(CHECKS).flatMap(tab => tabCoverage(tab, checks[tab]).filter(row => row.panel === panel))
}

// Stored enrichment entries can include provider failures as well as observations.
// `entries` lists every target (unrun ones as undefined), so checking one of
// several targets is never presented as a completed section.
export function summarizeStoredReports(entries, expected = 0) {
  const values = Object.values(entries || {})
  const rows = values.map(entry => {
    if (!entry) return { status: 'not_checked' }
    const status = reportStatus(entry.report, { error: entry.error, failure: entry.failure })
    return {
      status,
      reason: statusReason(status, { report: entry.report, error: entry.failure || entry.error }),
      checkedAt: reportTime(entry.report)
    }
  })
  const done = rows.filter(row => row.status !== 'not_checked').length
  while (done && rows.length < expected) rows.push({ status: 'not_checked' })
  const summary = summarizeChecks(rows)
  return { status: summary.status, checkedAt: summary.lastChecked,
    ...(needsRetry(summary.status) ? { reason: rows.find(row => needsRetry(row.status))?.reason } : {}),
    ...(summary.status === 'started' ? { detail: done + ' of ' + rows.length + ' checked' } : {}) }
}
