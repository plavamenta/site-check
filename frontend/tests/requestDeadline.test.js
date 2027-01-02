import { test } from 'node:test'
import { setImmediate } from 'node:timers/promises'
import assert from 'node:assert/strict'
import { apiRequest, unpackReport, requestTimeoutMs, DEFAULT_REQUEST_TIMEOUT_MS, SUBFINDER_REQUEST_TIMEOUT_MS } from '../src/api/client.js'
import { beginAnalysisRequest, collectedSnapshot, setAnalysisInvestigation, recentReportRequest } from '../src/utils/analysisResults.js'
import { siteWarning } from '../src/utils/siteAvailability.js'

const envelope = {
  status: 'ok', target: 'example.com', source: 'fixture', checked_at: '2026-01-01T00:00:00Z',
  cached: false, data: {}, warnings: [], error: null
}
const response = () => new Response(JSON.stringify(envelope), {
  headers: { 'content-type': 'application/json' }
})

test('Subfinder retains its longer budget; other analysis endpoints share a default', () => {
  assert.equal(requestTimeoutMs('/api/subdomains/example.com?refresh=true'), SUBFINDER_REQUEST_TIMEOUT_MS)
  assert.equal(requestTimeoutMs('/api/subdomains/example.com/verify', 'POST'), DEFAULT_REQUEST_TIMEOUT_MS)
  assert.equal(requestTimeoutMs('/api/client-side/resources/example.com'), DEFAULT_REQUEST_TIMEOUT_MS)
})

test('timeout is unavailable, not user cancellation, and aborts fetch', async t => {
  let signal
  t.mock.method(globalThis, 'fetch', (_, options) => {
    signal = options.signal
    return new Promise(() => {})
  })
  await assert.rejects(apiRequest('/api/test', { timeoutMs: 10 }),
    { code: 'TIMEOUT', apiStatus: 'unavailable' })
  assert.equal(signal.aborted, true)
})

test('deadline includes JSON body parsing, not just response headers', async t => {
  t.mock.method(globalThis, 'fetch', async () => ({
    ok: true, headers: new Headers({ 'content-type': 'application/json' }),
    json: () => new Promise(() => {})
  }))
  await assert.rejects(apiRequest('/api/test', { timeoutMs: 10 }), { code: 'TIMEOUT' })
})

test('caller abort retains AbortError even when transport ignores AbortSignal', async t => {
  t.mock.method(globalThis, 'fetch', () => new Promise(() => {}))
  const controller = new AbortController()
  const pending = apiRequest('/api/test', { signal: controller.signal, timeoutMs: 500 })
  controller.abort()
  await assert.rejects(pending, { name: 'AbortError' })
})

test('pre-aborted caller never sends a request', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => response())
  const controller = new AbortController()
  controller.abort()
  await assert.rejects(apiRequest('/api/test', { signal: controller.signal }), { name: 'AbortError' })
  assert.equal(fetch.mock.callCount(), 0)
})

test('successful request is not aborted after completion', async t => {
  let signal
  t.mock.method(globalThis, 'fetch', async (_, options) => {
    signal = options.signal
    return response()
  })
  const result = await apiRequest('/api/test', { timeoutMs: 20 })
  assert.equal(result.api.status, 'ok')
  await new Promise(resolve => setTimeout(resolve, 35))
  assert.equal(signal.aborted, false)
})

test('a late success after timeout cannot repopulate report request cache', async t => {
  setAnalysisInvestigation(null, { reset: true })
  let finish
  t.mock.method(globalThis, 'fetch', () => new Promise(resolve => { finish = resolve }))
  const path = '/api/dns-comparison/example.com'
  await assert.rejects(apiRequest(path, { timeoutMs: 10 }), { code: 'TIMEOUT' })
  finish(new Response(JSON.stringify({ ...envelope, checked_at: new Date().toISOString() }), {
    headers: { 'content-type': 'application/json' }
  }))
  await setImmediate()
  assert.equal(recentReportRequest(path), null)
})

test('the first abort reason wins even when the caller aborts during deadline cancellation', async t => {
  const caller = new AbortController()
  t.mock.method(globalThis, 'fetch', (_, { signal }) => {
    signal.addEventListener('abort', () => caller.abort(), { once: true })
    return new Promise(() => {})
  })
  await assert.rejects(apiRequest('/api/test', { signal: caller.signal, timeoutMs: 10 }),
    { code: 'TIMEOUT', apiStatus: 'unavailable' })
  assert.equal(caller.signal.aborted, true)
})

test('a caller-provided TimeoutError is still caller cancellation', async t => {
  const caller = new AbortController()
  const reason = new DOMException('Caller deadline', 'TimeoutError')
  t.mock.method(globalThis, 'fetch', () => new Promise(() => {}))
  const pending = apiRequest('/api/test', { signal: caller.signal })
  caller.abort(reason)
  await assert.rejects(pending, error => error === reason)
})

test('late JSON completion after timeout cannot publish availability or a second journal entry', async t => {
  const host = 'late-json.example.com'
  const path = '/api/server-side/headers/' + host
  setAnalysisInvestigation(host, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  let finish
  t.mock.method(globalThis, 'fetch', async () => ({
    ok: true, headers: new Headers({ 'content-type': 'application/json' }),
    json: () => new Promise(resolve => { finish = resolve })
  }))
  await assert.rejects(apiRequest(path, { timeoutMs: 10 }), { code: 'TIMEOUT' })
  assert.equal(collectedSnapshot(host).calls, 1)
  finish({ ...envelope, target: host, checked_at: new Date().toISOString(), data: { http_status: 404 } })
  await setImmediate()
  assert.equal(collectedSnapshot(host).calls, 1)
  assert.equal(recentReportRequest(path), null)
  assert.equal(siteWarning(host), null)
})

test('manual cancellation never publishes a late result or a synthetic error observation', async t => {
  const host = 'late-cancel.example.com'
  const path = '/api/server-side/headers/' + host
  setAnalysisInvestigation(host, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  let finish
  t.mock.method(globalThis, 'fetch', () => new Promise(resolve => { finish = resolve }))
  const caller = new AbortController()
  const pending = apiRequest(path, { signal: caller.signal })
  caller.abort()
  await assert.rejects(pending, { name: 'AbortError' })
  finish(new Response(JSON.stringify({
    ...envelope, target: host, checked_at: new Date().toISOString(), data: { http_status: 404 }
  }), { headers: { 'content-type': 'application/json' } }))
  await setImmediate()
  assert.equal(collectedSnapshot(host).calls, 0)
  assert.equal(recentReportRequest(path), null)
  assert.equal(siteWarning(host), null)
})

test('a pre-cancelled refresh leaves a completed cached observation intact', async t => {
  const path = '/api/dns-comparison/pre-cancel.example.com'
  setAnalysisInvestigation(null, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  beginAnalysisRequest(path).publish(unpackReport({ ...envelope, checked_at: new Date().toISOString() }))
  const fetch = t.mock.method(globalThis, 'fetch', async () => response())
  const caller = new AbortController()
  caller.abort()
  await assert.rejects(apiRequest(path + '?refresh=true', { signal: caller.signal }), { name: 'AbortError' })
  assert.equal(fetch.mock.callCount(), 0)
  assert.ok(recentReportRequest(path))
})

test('caller abort after completion cannot undo a published report', async t => {
  const path = '/api/dns-comparison/completed.example.com'
  setAnalysisInvestigation(null, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  t.mock.method(globalThis, 'fetch', async () => new Response(JSON.stringify({
    ...envelope, checked_at: new Date().toISOString()
  }), { headers: { 'content-type': 'application/json' } }))
  const caller = new AbortController()
  const report = await apiRequest(path, { signal: caller.signal })
  caller.abort()
  assert.equal(report.api.status, 'ok')
  assert.deepEqual(recentReportRequest(path), report)
})

test('refresh invalidates reusable data before starting and publishes the new result', async t => {
  const path = '/api/dns-comparison/refresh.example.com'
  setAnalysisInvestigation(null, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  beginAnalysisRequest(path).publish(unpackReport({
    ...envelope, checked_at: new Date().toISOString(), data: { marker: 'old' }
  }))
  t.mock.method(globalThis, 'fetch', async () => {
    assert.equal(recentReportRequest(path), null)
    return new Response(JSON.stringify({
      ...envelope, checked_at: new Date().toISOString(), data: { marker: 'new' }
    }), { headers: { 'content-type': 'application/json' } })
  })
  await apiRequest(path + '?refresh=true')
  assert.equal(recentReportRequest(path).marker, 'new')
})

test('cancelling a normal GET preserves previously completed reusable evidence', async t => {
  const path = '/api/dns-comparison/cancel-cache.example.com'
  setAnalysisInvestigation(null, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  beginAnalysisRequest(path).publish(unpackReport({
    ...envelope, checked_at: new Date().toISOString(), data: { marker: 'old' }
  }))
  t.mock.method(globalThis, 'fetch', () => new Promise(() => {}))
  const caller = new AbortController()
  const pending = apiRequest(path, { signal: caller.signal })
  caller.abort()
  await assert.rejects(pending, { name: 'AbortError' })
  assert.equal(recentReportRequest(path).marker, 'old')
})
