import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { ALL_REPORT_ITEMS, QUICK_SCAN, TEMPLATES, reportContext, estimateRequests, runReport } from '../src/utils/reportPlan.js'
import { matchesSearch, dependencyNotes, sharedRequests } from '../src/utils/reportSelection.js'
import { findingsConclusion, severityLevel } from '../src/utils/investigationSummary.js'
import { countsLabel, countResults } from '../src/utils/analysisStatus.js'
import { recordRun, recentActivity } from '../src/utils/activity.js'
import { explainFinding, hasExplanation } from '../src/utils/findingExplanations.js'
import { buildSecurityFindings } from '../src/utils/securityFindings.js'

const at = '2026-12-30T12:00:00Z'
const context = reportContext('shop.example.com', 'example.com', 'https://shop.example.com/')
const select = keys => ALL_REPORT_ITEMS.filter(item => keys.includes(item.key))
const noRecent = () => null
const IPS = { 'example.com': ['192.0.2.1', '192.0.2.2'], 'shop.example.com': ['198.51.100.7'] }

function backend(names = ['a.example.com']) {
  const calls = []
  const request = async (url, options = {}) => {
    calls.push(url)
    const data = {}
    if (url.startsWith('/api/discovery/')) data.public_addresses = IPS[url.split('/').at(-1)]
    if (url.startsWith('/api/subdomains/') && !options.method) Object.assign(data, { domain: 'example.com', subdomains: names, total_matching: names.length, snapshot_id: 'a'.repeat(32), page: 1, page_size: 15, total_pages: 1 })
    if (url.endsWith('/verify')) {
      const { hostnames } = JSON.parse(options.body)
      Object.assign(data, { total_checked: hostnames.length, results: hostnames.map(domain => ({ domain, status: 'Resolved', public_addresses: ['192.0.2.9'] })) })
    }
    return { ...data, api: { status: 'ok', target: 'example.com', source: 'Test', checked_at: at, cached: false, warnings: [], error: null } }
  }
  return { calls, request }
}

test('the estimate equals the requests a report sends when nothing depends on discovery', async () => {
  const everything = ALL_REPORT_ITEMS.filter(item => !['verify', 'cname', 'subdomains', 'manual'].includes(item.operation)).map(item => item.key)
  for (const keys of [QUICK_SCAN, everything, ['network:bgp', 'reputation:abuse', 'network:mapping']]) {
    const { calls, request } = backend()
    const estimate = estimateRequests(select(keys), { ...context, consent: true }, { recent: noRecent, addresses: IPS })
    await runReport(select(keys), { ...context, consent: true }, { request, recent: noRecent })
    assert.equal(estimate.min, estimate.max)
    assert.equal(calls.length, estimate.max, keys.join())
  }
  assert.equal(estimateRequests(select(QUICK_SCAN), context, { recent: noRecent }).max, 4)
  assert.ok(QUICK_SCAN.length > 4)
})

test('with discovery-dependent checks the sent requests fall inside the estimated range', async () => {
  const keys = TEMPLATES['Infrastructure Reconnaissance']
  for (const names of [['a.example.com'], Array.from({ length: 40 }, (_, i) => 'h' + i + '.example.com')]) {
    const { calls, request } = backend(names)
    const options = { ...context, dnsCheckLimit: 50 }
    const estimate = estimateRequests(select(keys), options, { recent: noRecent })
    await runReport(select(keys), options, { request, recent: noRecent })
    assert.ok(estimate.min < estimate.max)
    assert.ok(calls.length >= estimate.min && calls.length <= estimate.max, calls.length + ' of ' + JSON.stringify(estimate))
  }
})

test('recently fetched requests are not counted as new calls', () => {
  const estimate = estimateRequests(select(['general:registration', 'general:tls', 'general:dns']), context,
    { recent: url => url === '/api/domain/shop.example.com' ? {} : null })
  assert.deepEqual(estimate, { min: 1, max: 1, reused: 1 })
})

test('IP checks use the chosen address, record it, and say how many there were', async () => {
  const items = select(['network:bgp', 'reputation:abuse'])
  const first = backend()
  const defaults = await runReport(items, { ...context, consent: true }, { request: first.request, recent: noRecent })
  assert.deepEqual(defaults.ip_choice, { scope: '192.0.2.1', target: '198.51.100.7' })
  assert.ok(defaults.results.find(row => row.key === 'network:bgp').warnings.some(text => /One of 2 public addresses/.test(text)))

  const second = backend()
  const chosen = await runReport(items, { ...context, consent: true, scopeIP: '192.0.2.2' }, { request: second.request, recent: noRecent })
  assert.ok(second.calls.includes('/api/network/bgp/192.0.2.2'))
  assert.equal(chosen.ip_choice.scope, '192.0.2.2')

  const rotated = backend()
  const stale = await runReport(select(['network:bgp']), { ...context, scopeIP: '192.0.2.200' }, { request: rotated.request, recent: noRecent })
  assert.ok(rotated.calls.includes('/api/network/bgp/192.0.2.200'))
  assert.ok(stale.results[0].warnings.some(text => /not in the latest DNS answer/.test(text)))
})

test('search, dependencies and shared requests describe the report sections', () => {
  const find = query => ALL_REPORT_ITEMS.filter(item => matchesSearch(item, item.tab, query)).map(item => item.key)
  assert.ok(find('ssl').includes('general:tls'))
  assert.ok(find('COOKIE').includes('server-side:headers'))
  assert.ok(find('takeover').includes('discovery:cname'))
  assert.equal(find('nothing-like-this').length, 0)

  const item = key => ALL_REPORT_ITEMS.find(row => row.key === key)
  assert.match(dependencyNotes(item('discovery:verification'), [])[0], /Requires Subfinder discovery – runs automatically/)
  assert.match(dependencyNotes(item('discovery:cname'), ['discovery:subfinder'])[0], /\(selected\)/)
  assert.match(dependencyNotes(item('discovery:subfinder'), []).join(), /Needed by DNS verification, CNAME inspection/)
  assert.match(dependencyNotes(item('network:bgp'), []).join(), /Public IP discovery/)
  assert.match(dependencyNotes(item('reputation:abuse'), [], context)[0], /address lookup of shop\.example\.com/)
  const shared = sharedRequests(context).map(list => list.map(row => row.key))
  assert.ok(shared.some(list => list.includes('server-side:headers') && list.includes('server-side:information')))
})

test('the conclusion counts findings by severity and never calls an empty result safe', () => {
  const of = (...severities) => severities.map(severity => ({ severity }))
  assert.equal(findingsConclusion(of('info', 'Informational', 'info', 'info', 'info'), 3), '5 findings, all informational.')
  assert.equal(findingsConclusion(of('Review'), 1), '1 finding, to review.')
  assert.equal(findingsConclusion(of('high', 'warning', 'warning', 'info'), 4), '4 findings: 1 high, 2 warnings, 1 informational.')
  assert.match(findingsConclusion([], 2), /does not establish safety/)
  assert.match(findingsConclusion([], 0), /No conclusion yet/)
  assert.equal(severityLevel('medium'), 'review')
})

test('counters are written out, so checks that never ran do not look like failures', () => {
  assert.equal(countsLabel({ observed: 13, incomplete: 2, unchecked: 37, pending: 0, started: 0 }), '13 completed, 2 incomplete, 37 not started')
  assert.equal(countsLabel({ observed: 0, incomplete: 0, unchecked: 7, pending: 1, started: 0 }), '0 completed, 1 running, 7 not started')
  assert.equal(countsLabel({ observed: 0, incomplete: 0, unchecked: 8, pending: 0, started: 0 }), '8 not started')
  assert.equal(countsLabel(countResults([{ status: 'ok' }, { status: 'no_data' }, { status: 'cancelled' }, { status: 'rate_limited' }])), '2 completed, 2 incomplete')
})

test('last activity logs finished runs, groups one operation and includes the latest report', () => {
  let log = []
  log = recordRun(log, 'general', 'dns', undefined, { status: 'observed' }, 1000)
  assert.equal(log.length, 0, 'hydrated evidence is not a run')
  log = recordRun(log, 'server-side', 'headers', { status: 'checking' }, { status: 'observed' }, 5000)
  log = recordRun(log, 'server-side', 'redirects', { status: 'checking' }, { status: 'partial' }, 5001)
  log = recordRun(log, 'general', 'dns', { status: 'checking' }, { status: 'error' }, 9000)
  const report = { target: 'shop.example.com', generated_at: new Date(7000).toISOString(), quick_scan: true, results: [{ status: 'ok' }, { status: 'error' }] }
  const entries = recentActivity({ log, report, domain: 'shop.example.com', labels: { general: 'Domain Intelligence' } })
  assert.deepEqual(entries.map(entry => entry.title), ['DNS records', 'Quick scan', 'Security headers, cookies & CSP and 1 more'])
  assert.equal(entries[0].outcome, 'Failed')
  assert.equal(entries[1].outcome, '1 completed, 1 incomplete')
  assert.equal(entries[2].outcome, '1 completed, 1 incomplete')
  assert.equal(recentActivity({ report, domain: 'other.example.com' }).length, 0)
})

test('every finding the app can produce explains risk, exceptions and fix', () => {
  const source = path => readFileSync(new URL('../../backend/services/server_side/' + path, import.meta.url), 'utf8')
  const titles = new Set()
  // Match finding literals regardless of how Ruff wraps Python arguments.
  for (const [file, pattern] of [
    ['csp_analysis.py', /"csp_[a-z_]+",\s*"([^"{]+)"/g],
    ['header_analysis.py', /finding\(\s*"[a-z_]+",\s*"([^"]+)"/g],
    ['cors_analysis.py', /"[a-z_]+",\s*"(?:warning|info)",\s*"([^"]+)"/g],
    ['cookie_security.py', /"message":\s*"([^"]+)"\s*,?\s*\}\s*\)/g],
    ['cookie_security.py', /add\(\s*"([^"]+)",/g]
  ]) for (const match of source(file).matchAll(pattern)) titles.add(match[1])
  for (const directive of ['base-uri', 'form-action', 'frame-ancestors']) titles.add('CSP uses broad ' + directive + ' sources')
  // Cookie advice messages are recommendations, not finding titles.
  const found = [...titles].filter(title => !/\.$/.test(title))
  assert.ok(found.length > 45, 'backend titles: ' + found.length)
  assert.deepEqual(found.filter(title => !hasExplanation(title)), [])

  const produced = buildSecurityFindings({ status: 'ok',
    https_redirects: { https_downgrade: true, http_to_https: false, http: { completed: true }, redirect_loop: true, blocked_destination: true, other_hostname_change: true },
    security_headers: ['Content-Security-Policy', 'Strict-Transport-Security', 'X-Frame-Options', 'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy']
      .flatMap(name => [{ name, status: 'Missing' }, { name, status: 'Review required' }]),
    cookie_security: { cookies: [], unparsed_count: 1 },
    response_insights: { information_disclosure: { headers: [{ header: 'Server', version_disclosed: true }] } } },
  { tls: { versions: [{ version: 'TLS 1.0', status: 'supported' }] }, documents: { documents: [{ document: 'security.txt', status: 'present', details: {} }] } })
  const titlesFromFrontend = produced.map(row => row.title).filter(title => !/^(Strict-Transport-Security|Referrer-Policy) requires review$/.test(title))
  titlesFromFrontend.push('Invalid __Host- cookie configuration', 'VirusTotal domain — flagged engines', 'AbuseIPDB — abuse reports', 'URLhaus — listed URLs',
    'urlscan.io — flagged scans', 'ThreatFox IP — matching IOC records', 'Provider detections reported', 'IP abuse reports', 'Listed malware-related URLs',
    'Flagged public scans', 'Matching IOC records', 'Cross-origin form actions', 'HTTP forms', 'Mixed content references', 'SPF configuration', 'DMARC configuration',
    'VPN indicator', 'TOR indicator', 'PROXY indicator', 'RESIDENTIAL PROXY indicator', 'Static script evidence', 'Consolidated script evidence', 'YARA rules matched',
    'Local network references observed', 'JavaScript API patterns observed', 'Obfuscation-related characteristics observed')
  assert.deepEqual(titlesFromFrontend.filter(title => !hasExplanation(title)), [])
  for (const title of titlesFromFrontend) {
    const { risk, fine, fix } = explainFinding({ title })
    assert.ok(risk && fine && fix, title)
    assert.ok(![risk, fine, fix].some(text => /Review this cookie attribute/.test(text)), title)
  }
  assert.equal(explainFinding({ title: 'Unknown', recommendation: 'Do X.' }).fix, 'Do X.')
})
