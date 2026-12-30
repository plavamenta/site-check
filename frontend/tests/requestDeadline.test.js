import { test } from 'node:test'
import { setImmediate } from "node:timers/promises"
import assert from 'node:assert/strict'
import { apiRequest, requestTimeoutMs, DEFAULT_REQUEST_TIMEOUT_MS, SUBFINDER_REQUEST_TIMEOUT_MS } from '../src/api/client.js'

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
  const { recentReportRequest, clearReportRequests } = await import('../src/utils/reportRequestCache.js')
  clearReportRequests()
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
