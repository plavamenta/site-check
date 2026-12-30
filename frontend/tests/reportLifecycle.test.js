import test from 'node:test'
import assert from 'node:assert/strict'
import { createReportRunGate } from '../src/utils/reportRunGate.js'
import { runReport, reportContext, ALL_REPORT_ITEMS } from '../src/utils/reportPlan.js'
import { mergeRetry, mergeTransfer } from '../src/utils/reportRetry.js'
import { createReportTransfer, targetRequest, transferredTarget } from '../src/utils/reportTransfer.js'
import { EXPORT_LIMIT_WARNING, safeReportTarget } from '../src/utils/reportDefinitions.js'
import { summaryChecks } from '../src/utils/investigationSummary.js'
import { ApiError } from '../src/api/client.js'
import { reportStatus } from '../src/utils/analysisStatus.js'
import { statusReason } from '../src/utils/retry.js'

const domain = 'example.com'
const ctx = reportContext(domain, domain, 'http://example.com/login')
const time = '2026-12-30T14:00:00Z'
const earlier = '2026-12-29T14:00:00Z'
const api = (status = 'ok', at = time, target = domain) => ({ status, target, checked_at: at, source: 'Test', cached: false, warnings: [], error: null })
const select = (...keys) => ALL_REPORT_ITEMS.filter(row => keys.includes(row.key))
const recent = () => null

test('report gate excludes simultaneous scan, generate, retry and collected-report writers', () => {
  const gate = createReportRunGate()
  const scan = gate.begin('quick')
  assert.ok(scan)
  assert.equal(gate.begin('builder'), null)
  scan.controller.abort()
  assert.equal(gate.begin('builder'), null, 'abort is not settlement')
  assert.equal(gate.finish(scan), true)
  const builder = gate.begin('builder')
  assert.ok(builder)
  assert.equal(gate.current(scan), false)
  assert.equal(gate.finish(scan), false, 'late scan cannot unlock a different run')
  assert.equal(gate.current(builder), true)
  assert.equal(gate.begin('quick'), null)
})

test('cancel preserves an already completed section but rejects a late result', async () => {
  const controller = new AbortController()
  let resolveLate
  const late = new Promise(resolve => { resolveLate = resolve })
  let completed
  const first = new Promise(resolve => { completed = resolve })
  let transfer
  const result = runReport(select('general:registration', 'general:ct'), ctx, {
    signal: controller.signal, recent,
    request: url => url.includes('/certificate-history') ? late : Promise.resolve({ api: api(), registration: { registrar: 'Test' } }),
    onUpdate: (id, status) => { if (id === 'general:registration' && status === 'ok') completed() },
    onTransfer: evidence => { transfer = evidence }
  })
  await first
  controller.abort()
  resolveLate({ api: api(), certificates: [] })
  const report = await result
  assert.equal(report.results.find(row => row.key === 'general:registration').status, 'ok')
  assert.equal(report.results.find(row => row.key === 'general:ct').status, 'cancelled')
  assert.deepEqual(Object.keys(transfer.responses), ['/api/domain/example.com'])
})

test('empty partial discovery cannot be reported as complete no data', async () => {
  const output = await runReport(select('discovery:verification', 'discovery:cname'), ctx, {
    recent, request: async url => {
      assert.match(url, /\/api\/subdomains\//)
      return { api: { ...api('partial'), warnings: ['Provider unavailable'] }, domain, total_matching: 0, subdomains: [], details: {} }
    }
  })
  assert.equal(output.results.length, 2)
  for (const row of output.results) {
    assert.equal(row.status, 'partial')
    assert.ok(row.warnings.includes('Provider unavailable'))
  }
})

test('completed CNAME absence is no_data rather than a finding or failure', async () => {
  const host = 'a.example.com'
  const output = await runReport(select('discovery:cname'), ctx, {
    recent, request: async url => url.startsWith('/api/dangling-dns/') ?
      { api: api('no_data', time, host), hostname: host, status: 'no_cname', cname_chain: [], resolvers: [] } :
      { api: api(), domain, total_matching: 1, subdomains: [host], details: {} }
  })
  assert.equal(output.results[0].status, 'no_data')
})

test('retry preserves stronger original report row and its native response', () => {
  const key = 'general:ct'
  const path = '/api/domain/example.com/certificate-history'
  const oldRaw = { api: api('ok', earlier), certificates: [{ id: 1 }] }
  const newRaw = { api: api('partial'), certificates: [] }
  const oldReport = { target: domain, results: [{ key, status: 'ok', checked_at: earlier }] }
  const newReport = { target: domain, results: [{ key, status: 'partial', checked_at: time }] }
  const old = createReportTransfer(ctx, [{ url: path, method: 'GET', raw: oldRaw }], oldReport)
  const next = createReportTransfer(ctx, [{ url: path, method: 'GET', raw: newRaw }], newReport)
  const report = mergeRetry(oldReport, newReport, [key])
  assert.equal(report.results[0].status, 'ok')
  const transfer = mergeTransfer(old, next, report)
  assert.equal(transfer.responses[path], old.responses[path])
  assert.equal(transfer.report, report)
})

test('same-quality but older retry is not presented as a freshly improved check', () => {
  const key = 'general:ct'
  const previous = { results: [{ key, status: 'partial', checked_at: time }] }
  const next = { results: [{ key, status: 'partial', checked_at: earlier }] }
  assert.equal(mergeRetry(previous, next, [key]).results[0].checked_at, time)
})

test('shared transfer retains a stronger section even if common API status is unchanged', () => {
  const path = '/api/domain/example.com'
  const old = createReportTransfer(ctx, [{ url: path, method: 'GET', raw: { api: api('partial', earlier), registration: { registrar: 'Test' }, endpoints: [] } }], {})
  const next = createReportTransfer(ctx, [{ url: path, method: 'GET', raw: { api: api('partial'), registration: { error: 'Unavailable' }, endpoints: [] } }], {})
  assert.equal(mergeTransfer(old, next, {}).responses[path], old.responses[path])
})

test('report-only resources and CORS observations restore only exact URL and default options', () => {
  for (const [prefix, routes] of [
    ['/api/client-side/resources/', ['/api/client-side/', '/api/client-side/resources/']],
    ['/api/server-side/cors/', ['/api/server-side/headers/', '/api/server-side/cors/']],
    ['/api/server-side/cors-preflight/', ['/api/server-side/headers/', '/api/server-side/cors-preflight/']]
  ]) {
    const url = targetRequest(prefix, domain, ctx.targetURL)
    const obs = [{ url, method: 'GET', raw: { api: api() } }]
    const transfer = createReportTransfer(ctx, obs, {})
    assert.equal(transferredTarget(transfer, domain, routes), ctx.targetURL)
    assert.equal(transferredTarget({ ...transfer, targetURL: 'https://example.com/login' }, domain, routes), null)
    assert.equal(transferredTarget({ ...transfer, targetURL: 'http://example.com/login/' }, domain, routes), null)
    assert.equal(transferredTarget(transfer, 'other.example.com', routes), null)
    const variant = createReportTransfer(ctx, [{ ...obs[0], url: url + '&include_third_party=true' }], {})
    assert.equal(transferredTarget(variant, domain, routes), null)
  }
})

test('retry transfer cannot mix the same host across two different pages', () => {
  const other = reportContext(domain, domain, 'https://example.com/other')
  const path = targetRequest('/api/client-side/', domain, ctx.targetURL)
  const old = createReportTransfer(ctx, [{ url: path, method: 'GET', raw: { api: api() } }], {})
  const next = createReportTransfer(other, [], {})
  assert.deepEqual(Object.keys(mergeTransfer(old, next, {}).responses), [])
})

test('summary respects exact scheme, path including trailing slash, and in-flight checks', () => {
  const target = 'https://example.com/login/'
  const report = { target: domain, investigation_scope: domain, results: [{ key: 'client-side:html', tab: 'client-side', label: 'HTML', status: 'ok', target, checked_at: time }] }
  for (const [url, status] of [
    ['https://example.com/login', 'unavailable'],
    ['http://example.com/login/', 'unavailable'],
    [target, 'checking']
  ]) {
    const checks = { 'client-side': { html: { target: url, status, checkedAt: earlier } } }
    assert.equal(summaryChecks(checks, report, domain, domain)['client-side'].html.status, status)
  }
})

test('section export warns only when size bounds omit evidence, not when provider completed', async () => {
  const result = await runReport(select('general:ct'), ctx, {
    recent, request: async () => ({ api: api(), certificates: Array.from({ length: 200 }, (_, id) => ({ id, raw_secret: 'never export' })), total_observed: 200 })
  })
  const row = result.results[0]
  assert.equal(row.status, 'ok')
  assert.equal(row.data.certificates.length, 100)
  assert.equal(row.data.total_observed, 200)
  assert.ok(row.warnings.includes(EXPORT_LIMIT_WARNING))
  assert.ok(!JSON.stringify(row).includes('never export'))
})

test('typed failures retain display messages and coverage semantics on failed refresh', () => {
  const failure = new ApiError('Provider refused the request', { apiStatus: 'blocked' })
  assert.equal(reportStatus(null, { error: failure.message, failure }), 'blocked')
  assert.equal(reportStatus({ api: api() }, { error: failure.message, failure }), 'partial')
  assert.equal(statusReason('blocked', { error: failure }), 'Provider refused the request.')
})

test('report target identity retains a supported long path while stripping query and fragment', () => {
  const target = 'https://example.com/' + 'x'.repeat(1500) + '/'
  assert.equal(safeReportTarget(target + '?token=secret#fragment'), target)
})
