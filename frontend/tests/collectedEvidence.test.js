import test from 'node:test'
import assert from 'node:assert/strict'
import { beginAnalysisRequest, collectedSnapshot, setAnalysisInvestigation } from '../src/utils/analysisResults.js'
import { buildCollectedReport } from '../src/utils/collectedEvidence.js'
import { renderReportHTML } from '../src/utils/reportExport.js'

const at = '2026-12-28T15:00:00Z'
function response(data, target = 'example.com', status = 'ok') {
  return { ...data, api: { target, source: 'Test', status, checked_at: at, cached: true, warnings: [], error: null } }
}
test('collected evidence captures GET and POST, multiple paths and targets, failures, and does not include later calls', () => {
  setAnalysisInvestigation('example.com')
  beginAnalysisRequest('/api/domain/example.com').publish(response({ registration: { registrar: 'Test' }, endpoints: [] }))
  beginAnalysisRequest('/api/client-side/example.com?scheme=http&path=%2Fproducts').publish(response({ forms: [], summary: { forms: 0 } }))
  beginAnalysisRequest('/api/subdomains/example.com/verify', 'POST').publish(response({ total_checked: 1, results: [{ domain: 'shop.example.com', status: 'Resolved' }] }))
  beginAnalysisRequest('/api/network/bgp/203.0.113.5').publish(response({ asn: 123 }, '203.0.113.5'))
  beginAnalysisRequest('/api/threat-hunting/ioc-reputation/example.com', 'POST').publish(response({ snapshot_id: 'SECRET_SNAPSHOT', type: 'domain', value: 'indicator.example', provider: 'virustotal', metrics: { malicious: 1 } }))
  beginAnalysisRequest('/api/server-side/headers/example.com?scheme=https&path=%2Fprivate').fail({ apiStatus: 'blocked', message: 'Blocked' })
  beginAnalysisRequest('/api/investigation-scope/example.com').publish(response({}))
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
  beginAnalysisRequest('/api/dns-records/example.com').publish(response({ records: [] }))
  assert.equal(report.collected_calls, 6)
  assert.equal(collectedSnapshot('example.com').calls, 7)
  assert.match(renderReportHTML(report), /Previously collected evidence/)
  assert.equal(collectedSnapshot('other.example').calls, 0)
  const late = beginAnalysisRequest('/api/dns-records/example.com')
  setAnalysisInvestigation('other.example')
  late.publish(response({ records: [] }))
  assert.equal(collectedSnapshot('other.example').calls, 0)
  setAnalysisInvestigation(null)
})
test('journal bounds earlier API observations and reports omissions', () => {
  setAnalysisInvestigation('example.com')
  for (let i = 0; i < 205; i++) beginAnalysisRequest('/api/reputation/urlhaus/example.com').publish(response({ url_count: i }))
  const snapshot = collectedSnapshot('example.com')
  assert.equal(snapshot.calls, 200)
  assert.equal(snapshot.dropped, 5)
  const report = buildCollectedReport('example.com', snapshot)
  assert.equal(report.omitted_calls, 5)
  assert.match(report.limitations.join(' '), /5 earlier/)
  setAnalysisInvestigation(null)
})
