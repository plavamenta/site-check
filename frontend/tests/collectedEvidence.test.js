import test from 'node:test'
import assert from 'node:assert/strict'
import { collectedEpoch, collectedSnapshot, setCollectedInvestigation, rememberCollectedResponse, rememberCollectedFailure, buildCollectedReport } from '../src/utils/collectedEvidence.js'
import { renderReportHTML } from '../src/utils/reportExport.js'

const at = '2026-12-28T15:00:00Z'
function response(data, target = 'example.com', status = 'ok') {
  return { ...data, api: { target, source: 'Test', status, checked_at: at, cached: true, warnings: [], error: null } }
}
test('collected evidence captures GET and POST, multiple paths and targets, failures, and does not include later calls', () => {
  setCollectedInvestigation('example.com')
  const epoch = collectedEpoch()
  rememberCollectedResponse('/api/domain/example.com', response({ registration: { registrar: 'Test' }, endpoints: [] }), epoch)
  rememberCollectedResponse('/api/client-side/example.com?scheme=http&path=%2Fproducts', response({ forms: [], summary: { forms: 0 } }), epoch)
  rememberCollectedResponse('/api/subdomains/example.com/verify', response({ total_checked: 1, results: [{ domain: 'shop.example.com', status: 'Resolved' }] }), epoch)
  rememberCollectedResponse('/api/network/bgp/203.0.113.5', response({ asn: 123 }, '203.0.113.5'), epoch)
  rememberCollectedResponse('/api/threat-hunting/ioc-reputation/example.com', response({ snapshot_id: 'SECRET_SNAPSHOT', type: 'domain', value: 'indicator.example', provider: 'virustotal', metrics: { malicious: 1 } }), epoch)
  rememberCollectedFailure('/api/server-side/headers/example.com?scheme=https&path=%2Fprivate', { apiStatus: 'blocked', message: 'Blocked' }, epoch)
  rememberCollectedResponse('/api/investigation-scope/example.com', response({}), epoch)
  const snapshot = collectedSnapshot('example.com')
  assert.equal(snapshot.calls, 6)
  const report = buildCollectedReport('example.com', snapshot)
  assert.equal(report.collected_calls, 6)
  assert.equal(report.mode, 'collected')
  assert.ok(report.results.some(r => r.target === 'http://example.com/products' && r.checked_at === at))
  assert.ok(report.results.some(r => r.base_key === 'discovery:verification'))
  assert.ok(report.results.some(r => r.base_key === 'network:bgp'))
  assert.ok(report.results.some(r => r.status === 'blocked' && r.target === 'https://example.com/private'))
  assert.ok(!JSON.stringify(report).includes('SECRET_SNAPSHOT'))
  rememberCollectedResponse('/api/dns-records/example.com', response({ records: [] }), epoch)
  assert.equal(report.collected_calls, 6)
  assert.equal(collectedSnapshot('example.com').calls, 7)
  assert.match(renderReportHTML(report), /Previously collected evidence/)
  assert.equal(collectedSnapshot('other.example').calls, 0)
  setCollectedInvestigation('other.example')
  rememberCollectedResponse('/api/dns-records/example.com', response({ records: [] }), epoch)
  assert.equal(collectedSnapshot('other.example').calls, 0)
  setCollectedInvestigation(null)
})
test('journal bounds earlier API observations and reports omissions', () => {
  setCollectedInvestigation('example.com')
  for (let i = 0; i < 205; i++) rememberCollectedResponse('/api/reputation/urlhaus/example.com', response({ url_count: i }), collectedEpoch())
  const snapshot = collectedSnapshot('example.com')
  assert.equal(snapshot.calls, 200)
  assert.equal(snapshot.dropped, 5)
  const report = buildCollectedReport('example.com', snapshot)
  assert.equal(report.omitted_calls, 5)
  assert.match(report.limitations.join(' '), /5 earlier/)
  setCollectedInvestigation(null)
})
