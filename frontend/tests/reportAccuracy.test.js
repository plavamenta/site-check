import test from 'node:test'
import assert from 'node:assert/strict'
import { ALL_REPORT_ITEMS, projectResult } from '../src/utils/reportDefinitions.js'
import { runReport } from '../src/utils/reportPlan.js'

const item = key => ALL_REPORT_ITEMS.find(i => i.key === key)
const api = (over = {}) => ({ status: 'ok', warnings: [], checked_at: '2026-12-30T10:00:00Z', cached: false, source: 'test', ...over })

test('TLS ignores an unrelated partial lookup in the shared response', () => {
  const row = projectResult(item('general:tls'), { api: api({ status: 'partial', warnings: ['Registration lookup incomplete.'] }),
    endpoints: [{ ip: '93.184.216.34', ssl: { valid: true, certificate_present: true } }] })
  assert.equal(row.status, 'ok')
  assert.deepEqual(row.warnings, [])
})

test('mapping never lists an outdated address as verified', async () => {
  const names = ['gone', 'slow', 'live', 'skipped'].map(n => n + '.example.com')
  const verification = Object.fromEntries(names.map(domain => [domain, { domain, status: 'Resolved', ipv4: ['93.184.216.34'] }]))
  const request = async url => {
    if (url.startsWith('/api/discovery')) return { public_addresses: [], api: api() }
    if (url.endsWith('/verify')) return { api: api(), results: [
      { domain: 'gone.example.com', status: 'NXDOMAIN', errors: {} },
      { domain: 'slow.example.com', status: 'Timeout', errors: { A: 'Timeout' } },
      { domain: 'live.example.com', status: 'Resolved', ipv4: ['93.184.216.35'], errors: {} }] }
    return { api: api(), domain: 'example.com', subdomains: names.slice(0, 3), total_matching: 3 }
  }
  const report = await runReport([item('discovery:verification'), item('network:mapping')],
    { domain: 'example.com', scope: 'example.com', verification }, { request, recent: () => null })
  const { data } = report.results.find(r => r.key === 'network:mapping')
  assert.deepEqual(data.verified.map(r => r.domain), ['live.example.com'])
  assert.deepEqual(data.historical.map(r => [r.domain, r.recheck]), [['gone.example.com', 'NXDOMAIN'], ['skipped.example.com', 'Not rechecked']])
  assert.deepEqual(data.recheck_failed.map(r => [r.domain, r.recheck]), [['slow.example.com', 'Timeout']])
})

test('a failed section of a shared response says why', () => {
  const row = projectResult(item('general:registration'), { api: api(), registration: { error: 'RDAP connection failed' } })
  assert.equal(row.status, 'unavailable')
  assert.equal(row.error.message, 'Registration lookup: RDAP connection failed')
})
