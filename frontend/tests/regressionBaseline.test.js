// Executable reproductions of known defects in the unmodified application.
// TODO markers keep the baseline green; remove each marker with its fix.
// All input is synthetic. No real provider, API or network call is made.
import test from 'node:test'
import assert from 'node:assert/strict'
import { ApiError } from '../src/api/client.js'
import { reportStatus } from '../src/utils/analysisStatus.js'
import { summaryChecks } from '../src/utils/investigationSummary.js'
import { ALL_REPORT_ITEMS, reportContext, runReport } from '../src/utils/reportPlan.js'
import { retryPlan, mergeRetry } from '../src/utils/reportRetry.js'
import { noteAvailability, siteWarning } from '../src/utils/siteAvailability.js'

const domain = 'example.com'
const host = 'a.example.com'
const at = '2026-12-30T14:00:00Z'
const earlier = '2026-12-29T14:00:00Z'
const context = reportContext(domain, domain, 'https://example.com/', { dnsCheckLimit: 15 })
const select = key => ALL_REPORT_ITEMS.filter(item => item.key === key)
const recent = () => null
const api = (status, target = domain, warnings = []) => ({
  status, target, source: 'Synthetic provider', checked_at: at,
  cached: false, warnings, error: null
})
const discovery = (status = 'ok') => ({
  api: api(status, domain, status === 'partial' ? ['Discovery provider incomplete.'] : []),
  domain, subdomains: [host], details: { [host]: [] },
  total_matching: status === 'partial' ? 15 : 1, page: 1,
  page_size: 15, total_pages: 1, snapshot_id: 'a'.repeat(32)
})
const verification = (status = 'ok') => ({
  api: api(status), total_checked: 1,
  results: [{ domain: host, status: status === 'no_data' ? 'NXDOMAIN' : 'Resolved',
    ipv4: status === 'no_data' ? [] : ['192.0.2.1'], ipv6: [] }]
})

test('R01: DNS verification inherits incomplete discovery and its warning', { todo: 'Phase 1' }, async () => {
  const report = await runReport(select('discovery:verification'), context, {
    recent, request: async url => url.endsWith('/verify') ? verification() : discovery('partial')
  })
  const row = report.results[0]
  assert.equal(row.data.total_checked, 1)
  assert.equal(row.status, 'partial')
  assert.ok(row.warnings.includes('Discovery provider incomplete.'))
})

test('R02: a completed DNS verification with only no_data batches remains no_data', { todo: 'Phase 1' }, async () => {
  const report = await runReport(select('discovery:verification'), context, {
    recent, request: async url => url.endsWith('/verify') ? verification('no_data') : discovery()
  })
  assert.equal(report.results[0].data.total_checked, 1)
  assert.equal(report.results[0].status, 'no_data')
})

test('R03: CNAME inspection inherits incomplete discovery and its warning', { todo: 'Phase 1' }, async () => {
  const report = await runReport(select('discovery:cname'), context, {
    recent, request: async url => url.startsWith('/api/dangling-dns/') ?
      { api: api('no_data', host), hostname: host, status: 'no_cname', cname_chain: [], resolvers: [] } :
      discovery('partial')
  })
  const row = report.results[0]
  assert.equal(row.data.attempted_count, 1)
  assert.equal(row.status, 'partial')
  assert.ok(row.warnings.includes('Discovery provider incomplete.'))
})

test('R04: retrying mapping also updates successfully rechecked verification, but not unrelated rows', { todo: 'Phase 1' }, () => {
  const previous = { target: domain, investigation_scope: domain, results: [
    { key: 'network:mapping', status: 'partial' },
    { key: 'discovery:verification', status: 'partial' },
    { key: 'general:dns', status: 'partial' }
  ] }
  const keys = ['network:mapping']
  assert.ok(retryPlan(previous, keys).some(item => item.key === 'discovery:verification'))
  const next = { ...previous, generated_at: at, results: previous.results.map(row => ({ ...row, status: 'ok' })) }
  const merged = mergeRetry(previous, next, keys)
  assert.equal(merged.results[0].status, 'ok')
  assert.equal(merged.results[1].status, 'ok')
  assert.equal(merged.results[2].status, 'partial')
})

test('R05: a typed API error preserves rate_limited as the analysis status', { todo: 'Phase 1' }, () => {
  const error = new ApiError('Rate limited', { status: 429, apiStatus: 'rate_limited' })
  assert.equal(reportStatus(null, { error }), 'rate_limited')
})

test('R06: a newer successful report supersedes stale failed live evidence for the same domain check', { todo: 'Phase 1 / 6' }, () => {
  const live = { general: { registration: { status: 'unavailable', target: domain, checkedAt: earlier } } }
  const report = { target: domain, investigation_scope: domain, results: [
    { key: 'general:registration', tab: 'general', label: 'Domain registration',
      status: 'ok', target: domain, checked_at: at, cached: false }
  ] }
  const summary = summaryChecks(live, report, domain, domain)
  assert.equal(summary.general.registration.status, 'observed')
  assert.equal(summary.general.registration.checkedAt, at)
})

test('R07: a late older cached response does not override a successful newer page observation', { todo: 'Phase 1 / 6' }, () => {
  const hostname = 'cache-order.example.com'
  noteAvailability('/api/server-side/headers/' + hostname + '?path=%2F', {
    http_status: 200, api: { ...api('ok', hostname), checked_at: at }
  })
  assert.equal(siteWarning(hostname), null)
  noteAvailability('/api/client-side/' + hostname + '?path=%2F', {
    http_status: 404, api: { ...api('no_data', hostname), checked_at: earlier, cached: true }
  })
  assert.equal(siteWarning(hostname), null)
})

test('R08: a request resolving after cancellation is not marked complete or transferred', { todo: 'Phase 1 / 4' }, async () => {
  const controller = new AbortController()
  let started
  let finish
  let transfer
  const startedRequest = new Promise(resolve => { started = resolve })
  const lateResponse = new Promise(resolve => { finish = resolve })
  const running = runReport(select('general:registration'), context, {
    signal: controller.signal, recent,
    request: () => { started(); return lateResponse },
    onTransfer: value => { transfer = value }
  })
  await startedRequest
  controller.abort()
  finish({ api: api('ok'), registration: { registrar: 'Synthetic Registrar' } })
  const report = await running
  assert.equal(report.cancelled, true)
  assert.equal(Object.keys(transfer.responses).length, 0)
  assert.equal(report.results[0].status, 'cancelled')
})
