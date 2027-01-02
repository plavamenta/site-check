import test from 'node:test'
import assert from 'node:assert/strict'
import { apiRequest } from '../src/api/client.js'
import { getDiscovery } from '../src/api/discovery.js'
import {
  beginAnalysisRequest, collectedSnapshot, recentReportRequest, setAnalysisInvestigation
} from '../src/utils/analysisResults.js'
import {
  canImportObservation, copyNativeResponse, isRefreshRequest, requestKey, withRefresh
} from '../src/utils/analysisRequestIdentity.js'
import { createRequestOrdering } from '../src/utils/requestOrdering.js'
import { isSupersededEvidence } from '../src/utils/collectedEvidence.js'
import { createReportTransfer, reportSnapshot, transferredResponse } from '../src/utils/reportTransfer.js'
import { mergeInventoryTransfer } from '../src/utils/investigationScope.js'
import { ALL_REPORT_ITEMS, projectResult } from '../src/utils/reportDefinitions.js'
import { summaryChecks } from '../src/utils/investigationSummary.js'
import { siteWarning } from '../src/utils/siteAvailability.js'

const host = 'example.com'
const headers = '/api/server-side/headers/' + host
const dns = '/api/discovery/' + host
const comparison = '/api/dns-comparison/' + host
const context = { domain: host, scope: host, targetURL: 'https://example.com/' }
const reset = () => setAnalysisInvestigation(host, { reset: true })

function metadata(extra = {}) {
  return { status: 'ok', target: host, source: 'fixture', checked_at: new Date().toISOString(),
    cached: false, warnings: [], error: null, ...extra }
}
const raw = (data, extra) => ({ ...data, api: metadata(extra) })
const response = (data, extra) => new Response(JSON.stringify({ ...metadata(extra), data }), {
  headers: { 'content-type': 'application/json' }
})
function setup(t) { reset(); t.after(() => setAnalysisInvestigation(null, { reset: true })) }
function deferredFetch(t) {
  const calls = []
  t.mock.method(globalThis, 'fetch', (url, options) => new Promise((resolve, reject) =>
    calls.push({ url, options, resolve, reject })))
  return calls
}

test('latest issued GET owns cache and availability even when an older response arrives last', async t => {
  setup(t)
  const calls = deferredFetch(t)
  const old = apiRequest(headers + '?scheme=https&path=%2F')
  const latest = apiRequest(headers + '?path=%2F&scheme=https', { refresh: true })
  assert.equal(calls.length, 2)
  assert.equal(isRefreshRequest(calls[1].url), true)
  assert.equal(calls[1].options.cache, 'no-store')
  calls[1].resolve(response({ http_status: 200 }))
  const current = await latest
  calls[0].resolve(response({ http_status: 404 }))
  const late = await old
  assert.equal(late.http_status, 404)
  assert.equal(recentReportRequest(headers + '?path=%2F&scheme=https').http_status, 200)
  assert.equal(siteWarning(host), null)
  assert.equal(canImportObservation(current), true)
  assert.equal(canImportObservation(late), false)
  assert.equal(canImportObservation(copyNativeResponse(late)), false)
  const history = collectedSnapshot(host)
  assert.equal(history.calls, 2)
  assert.ok(history.results.some(isSupersededEvidence))
  assert.ok(history.results.some(row => !isSupersededEvidence(row)))
})

test('late ordinary GET failure cannot evict a newer successful GET response', async t => {
  setup(t)
  const calls = deferredFetch(t)
  const old = apiRequest(comparison)
  const newer = apiRequest(comparison)
  calls[1].resolve(response({ marker: 'new' }))
  await newer
  calls[0].reject(new TypeError('late failure'))
  await assert.rejects(old, { code: 'NETWORK_ERROR' })
  assert.equal(recentReportRequest(comparison).marker, 'new')
  assert.equal(collectedSnapshot(host).calls, 2)
})

test('a failed or cancelled refresh does not allow an earlier request to repopulate cleared evidence', async t => {
  setup(t)
  for (const outcome of ['failure', 'cancel']) {
    reset()
    const cached = raw({ marker: 'cached' })
    beginAnalysisRequest(comparison).publish(cached)
    const old = beginAnalysisRequest(comparison)
    const fresh = beginAnalysisRequest(comparison + '?refresh=true')
    assert.equal(recentReportRequest(comparison), null)
    if (outcome === 'failure') fresh.fail({ code: 'TIMEOUT', apiStatus: 'unavailable', message: 'Timed out' })
    else fresh.cancel()
    const late = raw({ marker: 'late' })
    old.publish(late)
    assert.equal(recentReportRequest(comparison), null)
    assert.equal(canImportObservation(late), false)
    assert.equal(canImportObservation(cached), false)
  }
})

test('a normal cancellation preserves completed evidence, but an older in-flight result is not promoted', t => {
  setup(t)
  const completed = raw({ marker: 'completed' })
  beginAnalysisRequest(comparison).publish(completed)
  const old = beginAnalysisRequest(comparison)
  const newer = beginAnalysisRequest(comparison)
  assert.equal(canImportObservation(completed), false)
  newer.cancel()
  assert.equal(canImportObservation(completed), true)
  const late = raw({ marker: 'late' })
  old.publish(late)
  assert.equal(canImportObservation(late), false)
  assert.equal(recentReportRequest(comparison).marker, 'completed')
})

test('refresh URL construction is idempotent; options and other paths remain distinct', t => {
  setup(t)
  const login = headers + '?scheme=https&path=%2Flogin'
  const other = headers + '?scheme=https&path=%2Fother'
  beginAnalysisRequest(other).publish(raw({ http_status: 200 }))
  assert.equal(requestKey(withRefresh(login, true)), requestKey(login))
  assert.equal(new URL(withRefresh(login + '&refresh=false', true), 'http://sitecheck.local').searchParams.getAll('refresh').length, 1)
  assert.equal(withRefresh(login, false), login)
  assert.equal(isRefreshRequest(login + '&refresh=TRUE'), true)
  assert.equal(isRefreshRequest(login + '&refresh=1'), true)
  assert.equal(isRefreshRequest(login + '&refresh=false'), false)
  assert.equal(requestKey(login + '&refresh=invalid'), null)
  assert.equal(requestKey(login + '&refresh=false'), requestKey(login))
  assert.equal(isRefreshRequest(login + '&refresh=true&refresh=false'), false)
  const refresh = beginAnalysisRequest(withRefresh(login, true))
  assert.ok(recentReportRequest(other))
  refresh.cancel()
})

test('refresh clears all reusable Subfinder pages in the same scope, but not other scopes', t => {
  setup(t)
  const first = '/api/subdomains/example.com?page=1&page_size=15'
  const otherPage = '/api/subdomains/example.com?page=2&page_size=15&hide_dynamic=true'
  const otherScope = '/api/subdomains/shop.example.com?page=1&page_size=15'
  const previous = raw({ subdomains: ['www.example.com'] })
  beginAnalysisRequest(first).publish(previous)
  beginAnalysisRequest(otherScope).publish(raw({ subdomains: ['a.shop.example.com'] }))
  const pending = beginAnalysisRequest(otherPage)
  const refresh = beginAnalysisRequest(first + '&refresh=true')
  assert.equal(recentReportRequest(first), null)
  assert.ok(recentReportRequest(otherScope))
  assert.equal(canImportObservation(previous), false)
  pending.publish(raw({ subdomains: ['old.example.com'] }))
  assert.equal(recentReportRequest(otherPage), null)
  refresh.publish(raw({ subdomains: ['new.example.com'] }))
  assert.deepEqual(recentReportRequest(first).subdomains, ['new.example.com'])
})

test('DNS refresh replaces a normal pending operation; further waiters share the refreshed lookup', async t => {
  setup(t)
  const calls = deferredFetch(t)
  const older = getDiscovery(host)
  const fresh = getDiscovery(host, { refresh: true })
  const sameRefresh = getDiscovery(host, { refresh: true })
  const joined = getDiscovery(host)
  assert.equal(calls.length, 2)
  assert.equal(calls[1].url, dns + '?refresh=true')
  calls[0].resolve(response({ public_addresses: ['1.1.1.1'] }))
  assert.deepEqual((await older).public_addresses, ['1.1.1.1'])
  assert.equal(recentReportRequest(dns), null)
  const another = getDiscovery(host)
  assert.equal(calls.length, 2, 'old finalizer cannot remove new pending lookup')
  calls[1].resolve(response({ public_addresses: ['8.8.8.8'] }))
  for (const item of [fresh, sameRefresh, joined, another]) {
    assert.deepEqual((await item).public_addresses, ['8.8.8.8'])
  }
  assert.deepEqual((await getDiscovery(host)).public_addresses, ['8.8.8.8'])
  assert.equal(calls.length, 2)
})

test('DNS comparison refresh invalidates shared discovery reuse, including older pending results', async t => {
  setup(t)
  const calls = deferredFetch(t)
  const older = getDiscovery(host)
  const refresh = apiRequest(comparison, { refresh: true })
  calls[1].resolve(response({ resolvers: [] }))
  await refresh
  calls[0].resolve(response({ public_addresses: ['1.1.1.1'] }))
  await older
  assert.equal(recentReportRequest(dns), null)
  const next = getDiscovery(host)
  assert.equal(calls.length, 3)
  calls[2].resolve(response({ public_addresses: ['8.8.8.8'] }))
  assert.deepEqual((await next).public_addresses, ['8.8.8.8'])
})

test('a direct successful discovery response populates the same DNS cache; old provider timestamps cannot extend it', async t => {
  setup(t)
  const calls = deferredFetch(t)
  const direct = apiRequest(dns)
  calls[0].resolve(response({ public_addresses: ['8.8.8.8'] }))
  await direct
  assert.deepEqual((await getDiscovery(host)).public_addresses, ['8.8.8.8'])
  assert.equal(calls.length, 1)
  const refresh = apiRequest(dns, { refresh: true })
  calls[1].resolve(response({ public_addresses: ['1.1.1.1'] }, { checked_at: new Date(Date.now() - 31_000).toISOString() }))
  await refresh
  const next = getDiscovery(host)
  assert.equal(calls.length, 3)
  calls[2].resolve(response({ public_addresses: ['8.8.8.8'] }))
  await next
})

test('a report cannot newly import obsolete native data or supersede live status', t => {
  setup(t)
  const old = raw({ http_status: 200, security_headers: [] }, { checked_at: new Date(Date.now() + 1000).toISOString() })
  beginAnalysisRequest(headers).publish(old)
  const row = projectResult(ALL_REPORT_ITEMS.find(item => item.key === 'server-side:headers'), old)
  const report = { target: host, investigation_scope: host, results: [{ ...row }] }
  const transfer = createReportTransfer(context, [{ url: headers, method: 'GET', raw: old }], report)
  assert.ok(transferredResponse(transfer, headers))
  const newer = beginAnalysisRequest(headers)
  assert.equal(canImportObservation(old), false)
  newer.publish(raw({ http_status: 404 }))
  const earlier = reportSnapshot({ transfer: null }, report, transfer)
  assert.equal(transferredResponse(earlier.transfer, headers), null)
  assert.equal(earlier.report, report)
  assert.equal(createReportTransfer(context, [{ url: headers, method: 'GET', raw: old }], report).responses[headers], undefined)
})

test('a previously applicable DNS report row cannot replace live status after supersession', t => {
  setup(t)
  const old = raw({ resolvers: [], unique_ipv4: ['8.8.8.8'] }, { checked_at: new Date(Date.now() + 1000).toISOString() })
  beginAnalysisRequest(comparison).publish(old)
  const row = projectResult(ALL_REPORT_ITEMS.find(item => item.key === 'general:dns-comparison'), old)
  const report = { target: host, investigation_scope: host, results: [row] }
  const checks = { general: { 'dns-comparison': { status: 'error', checkedAt: new Date(Date.now() - 1000).toISOString(), target: row.target } } }
  assert.equal(summaryChecks(checks, report, host, host).general['dns-comparison'].status, 'observed')
  beginAnalysisRequest(comparison).publish(raw({ resolvers: [], unique_ipv4: ['1.1.1.1'] }))
  assert.equal(summaryChecks(checks, report, host, host).general['dns-comparison'].status, 'error')
})

test('inventory retries do not re-import identical references or overwrite a newer manual DNS check', () => {
  const old = { verified_at: '2026-12-29T11:00:00Z', status: 'Resolved' }
  const current = { verified_at: '2026-12-30T11:00:00Z', status: 'NXDOMAIN' }
  const inventories = { [host]: { verification: { 'a.example.com': current } } }
  const transfer = { domain: host, scope: host, inventory: { verification: { 'a.example.com': old } } }
  assert.equal(mergeInventoryTransfer(inventories, transfer, null), inventories)
  const another = { ...transfer, inventory: { verification: { 'a.example.com': current } } }
  assert.equal(mergeInventoryTransfer(inventories, another, another), inventories)
  const later = { ...old, verified_at: '2026-12-31T11:00:00Z' }
  const newest = { ...transfer, inventory: { verification: { 'a.example.com': later } } }
  assert.equal(mergeInventoryTransfer(inventories, newest, transfer)[host].verification['a.example.com'], later)
})

test('ordering table bounds completed keys without evicting a long-running active request', () => {
  const order = createRequestOrdering(1)
  const slow = order.begin('slow')
  const first = order.begin('first')
  assert.equal(first.finish('publish'), true)
  const second = order.begin('second')
  assert.equal(second.finish('publish'), true)
  assert.equal(first.importable(), false)
  assert.equal(second.importable(), true)
  assert.equal(slow.finish('publish'), true)
  assert.equal(slow.importable(), true)
  assert.equal(second.importable(), false)
  assert.equal(slow.finish('publish'), false)
})

test('implicit and explicit web defaults share an observation, but different paths or schemes do not', t => {
  setup(t)
  for (const prefix of ['/api/server-side/headers/', '/api/server-side/cors/',
    '/api/server-side/cors-preflight/', '/api/client-side/', '/api/client-side/resources/',
    '/api/threat-hunting/scripts/']) {
    const path = prefix + host
    assert.equal(requestKey(path + '?scheme=https&path=%2F'), requestKey(path))
    assert.notEqual(requestKey(path + '?scheme=http&path=%2F'), requestKey(path))
    assert.notEqual(requestKey(path + '?scheme=https&path=%2Fother'), requestKey(path))
  }
  const stale = beginAnalysisRequest(headers)
  const fresh = beginAnalysisRequest(headers + '?scheme=https&path=%2F&refresh=true')
  fresh.publish(raw({ http_status: 200 }))
  stale.publish(raw({ http_status: 404 }))
  assert.equal(recentReportRequest(headers).http_status, 200)
  assert.equal(siteWarning(host), null)
})

test('shared DNS aborts only after the last waiter cancels, then a new waiter can start immediately', async t => {
  setup(t)
  const calls = deferredFetch(t)
  const firstController = new AbortController()
  const secondController = new AbortController()
  const first = getDiscovery(host, { signal: firstController.signal })
  const second = getDiscovery(host, { signal: secondController.signal })
  assert.equal(calls.length, 1)
  firstController.abort()
  await assert.rejects(first, { name: 'AbortError' })
  assert.equal(calls[0].options.signal.aborted, false)
  secondController.abort()
  assert.equal(calls[0].options.signal.aborted, true)
  const next = getDiscovery(host)
  await assert.rejects(second, { name: 'AbortError' })
  assert.equal(calls.length, 2)
  calls[0].resolve(response({ public_addresses: ['1.1.1.1'] }))
  calls[1].resolve(response({ public_addresses: ['8.8.8.8'] }))
  assert.deepEqual((await next).public_addresses, ['8.8.8.8'])
  assert.deepEqual(recentReportRequest(dns).public_addresses, ['8.8.8.8'])
  assert.equal(collectedSnapshot(host).calls, 1)
})
