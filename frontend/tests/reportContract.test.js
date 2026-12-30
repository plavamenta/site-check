import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { ALL_REPORT_ITEMS, projectResult } from '../src/utils/reportDefinitions.js'
import { responses, fixtureFor, unpack } from './helpers/reportAudit.js'

// The fixtures are real backend responses (backend/tests/report_fixtures.py).

// Transport metadata, already carried by each report row's own envelope.
const METADATA = new Set(['cached', 'checked_at', 'source', 'cache_ttl', 'target', 'domain'])
// Returned by the backend on purpose but not copied into the report.
const OMITTED = {
  'general:domain': ['resolution_source', 'resolver', 'resolver_address', 'dns_records_source',
    'dns_records', 'dns_errors', 'dns_comparison'], // covered by the DNS sections
  'general:dns': ['queried_at', 'resolver', 'resolver_address'],
  'general:dns-security': ['registered_domain'],
  'discovery:subfinder': ['snapshot_id', 'page', 'page_size', 'total_pages', 'recursive', 'error'],
  'discovery:wildcard': ['scope'],
  'discovery:reverse': ['next_cursor', 'error'],
  'discovery:storage-dns': ['resolver', 'error'],
  'discovery:storage-content': ['error'],
  'network:bgp': ['error'], 'network:hosting': ['error'], 'network:privacy': ['error'],
  'reputation:threatfox': ['error', 'warnings'], 'reputation:threatfox-ip': ['error', 'warnings'],
  'server-side:headers': ['requested_url', 'cookie_security.summary', 'cookie_security.cookies.value_analysis',
    'security_headers.value', // raw values stay out of reports
    'status', 'blocked_response_headers'], // row status; reported as blocked_response
  'server-side:documents': ['status'], 'server-side:preflight': [],
  'server-side:cors': ['expected_probes', 'max_redirects', 'same_final_url'],
  'client-side:html': ['hostname', 'status', 'target_url', 'start_protocol', 'last_attempted_url',
    'failure_stage', 'http_fallback', 'error'],
  'client-side:resource-intelligence': ['hostname', 'status', 'target_url', 'page_id', 'error', 'warnings'],
  'threat-hunting:scripts': ['hostname', 'status', 'target_url', 'ioc_reputation']
}
// Read by the report but only returned in some situations (failures, limits).
const CONDITIONAL = new Set(['error', 'note', 'truncated', 'whois_server', 'metadata_error', 'verification_code',
  'verification_reason', 'verification_error', 'analysis_warning', 'blocked_response_headers', 'access_status',
  'residential_proxy', 'indicator', 'requested_limit', 'included_count', 'attempted_count'])

const fixtureName = item => Object.keys(responses).find(key => responses[key] === fixtureFor(item))
const sections = ALL_REPORT_ITEMS.filter(item => item.project)
const object = value => value && typeof value === 'object' && !Array.isArray(value)

function merge(a, b) {
  if (Array.isArray(a) && Array.isArray(b)) return Array.from({ length: Math.max(a.length, b.length) }, (_, i) => merge(a[i], b[i]))
  if (object(a) && object(b)) return Object.fromEntries([...new Set([...Object.keys(a), ...Object.keys(b)])].map(k => [k, merge(a[k], b[k])]))
  return a === undefined ? b : a
}
function lost(data, output, path = '', found = new Set()) {
  if (Array.isArray(data)) data.forEach((item, i) => lost(item, output?.[i], path, found))
  else if (object(data)) for (const [key, value] of Object.entries(data)) {
    const next = path ? path + '.' + key : key
    const kept = output?.[key]
    if (next === 'cookie_security') lost(value, { cookies: output?.cookies, unparsed_count: output?.unparsed_count }, next, found)
    else if (next === 'cookie_security.cookies') lost(value, output?.cookies, next, found)
    else if (kept === undefined) found.add(next)
    else lost(value, kept, next, found)
  }
  return found
}

test('every report section has a real backend fixture', () => {
  for (const item of sections) assert.ok(fixtureFor(item)?.data, item.key)
})

test('no returned value silently disappears from the report', () => {
  for (const name of Object.keys(responses)) {
    const items = sections.filter(item => fixtureName(item) === name)
    if (!items.length) continue
    const data = responses[name].data
    const output = items.reduce((all, item) => merge(all, item.project(unpack(responses[name]))), {})
    const unexplained = [...lost(data, output)].filter(path => !METADATA.has(path) && !(OMITTED[name] || []).includes(path))
    assert.deepEqual(unexplained.sort(), [], name)
  }
})

test('report sections only read fields the backend really returns', () => {
  const backend = new URL('../../backend/services/', import.meta.url)
  const source = readdirSync(backend, { recursive: true }).filter(f => f.endsWith('.py'))
    .map(f => readFileSync(new URL(f.replaceAll('\\', '/'), backend), 'utf8')).join('\n')
  const reputation = new Set(sections.filter(i => i.tab === 'reputation').flatMap(i => Object.keys(fixtureFor(i).data)))
  for (const item of sections) {
    const data = fixtureFor(item).data
    const reads = new Set()
    item.project(new Proxy(data, { get: (target, key) => { if (typeof key === 'string') reads.add(key); return target[key] } }))
    const known = key => key in data || key === 'api' || CONDITIONAL.has(key) || (item.tab === 'reputation' && reputation.has(key))
    assert.deepEqual([...reads].filter(key => !known(key)), [], item.key)
  }
  const added = readFileSync(new URL('../src/utils/reportPlan.js', import.meta.url), 'utf8') // fields the report run adds
  for (const key of CONDITIONAL) assert.ok(source.includes(key) || added.includes(key), 'unknown conditional field ' + key)
})

test('TLS certificates keep the start date and SAN values', () => {
  const item = ALL_REPORT_ITEMS.find(i => i.key === 'general:tls')
  const row = projectResult(item, unpack(responses['general:domain']))
  assert.equal(row.data.endpoints[0].ssl.valid_from, '2026-01-01T00:00:00+00:00')
  assert.deepEqual(row.data.endpoints[0].ssl.alternative_names, ['sitecheck-fixture.com', 'api.sitecheck-fixture.com'])
})
