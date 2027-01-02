import { test } from 'node:test'
import assert from 'node:assert/strict'
import { apiRequest, unpackReport } from '../src/api/client.js'
import { getDiscovery } from '../src/api/discovery.js'
import { beginAnalysisRequest, collectedSnapshot, setAnalysisInvestigation, recentReportRequest } from '../src/utils/analysisResults.js'

function envelope(status = 'ok', data = {}, extra = {}) {
  const failure = ['unavailable', 'blocked', 'rate_limited', 'error'].includes(status)
  return {
    status, target: 'example.com', source: 'Test',
    checked_at: '2026-01-01T00:00:00Z', cached: false, data,
    warnings: status === 'partial' ? ['Some requests failed.'] : [],
    error: failure ? { code: status.toUpperCase(), message: 'Lookup failed' } : null,
    ...extra
  }
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status, headers: { 'content-type': 'application/json' }
  })
}

test('unpacks metadata without overwriting domain-specific finding status', () => {
  const report = unpackReport(envelope('ok', { status: 'potential_dangling', severity: 'review' }))
  assert.equal(report.status, 'potential_dangling')
  assert.equal(report.api.status, 'ok')
  assert.equal(report.severity, 'review')
})

test('retains partial data and warnings and distinguishes confirmed absence', () => {
  const partial = unpackReport(envelope('partial', { records: ['8.8.8.8'] }))
  assert.deepEqual(partial.records, ['8.8.8.8'])
  assert.equal(partial.api.status, 'partial')
  assert.equal(partial.api.warnings.length, 1)
  assert.equal(unpackReport(envelope('no_data')).api.status, 'no_data')
})

test('terminal failures reject unless detailed evidence is explicitly requested', () => {
  for (const status of ['unavailable', 'blocked', 'rate_limited', 'error']) {
    assert.throws(() => unpackReport(envelope(status)), error =>
      error.apiStatus === status && error.code === status.toUpperCase())
    const report = unpackReport(envelope(status, { status: 'inconclusive' }), { keepReport: true })
    assert.equal(report.api.status, status)
    assert.equal(report.status, 'inconclusive')
  }
})

test('rejects malformed or legacy payloads', () => {
  for (const body of [
    { status: 'ok' },
    envelope('invented'),
    envelope('ok', {}, { cached: 'false' }),
    envelope('ok', {}, { error: { message: 'contradiction' } }),
    envelope('error', {}, { error: null }),
    envelope('ok', {}, { checked_at: 'not a date' })
  ]) assert.throws(() => unpackReport(body), { code: 'INVALID_RESPONSE' })
})

test('HTTP errors retain the standardized error code and do not expose 500 details', async t => {
  t.mock.method(globalThis, 'fetch', async () => json(envelope('rate_limited'), 429))
  await assert.rejects(apiRequest('/api/test'), { apiStatus: 'rate_limited', status: 429 })
  fetch.mock.mockImplementation(async () => json(envelope('error', {}, {
    error: { code: 'INTERNAL_ERROR', message: 'secret server data' }
  }), 500))
  await assert.rejects(apiRequest('/api/test'), error =>
    error.status === 500 && !error.message.includes('secret server data'))
})

test('failed or incomplete address discovery never becomes confirmed no public IPs', async t => {
  let reply = envelope('partial', { public_addresses: [] })
  t.mock.method(globalThis, 'fetch', async () => json(reply))
  await assert.rejects(getDiscovery('test.example.com'), { code: 'DNS_INCOMPLETE' })
  reply = envelope('unavailable', { public_addresses: [] })
  await assert.rejects(getDiscovery('test.example.com'), { apiStatus: 'unavailable' })
  reply = envelope('no_data', { public_addresses: [] })
  const data = await getDiscovery('test.example.com')
  assert.equal(data.api.status, 'no_data')
  assert.deepEqual(data.public_addresses, [])
})

test('partial discovery with addresses is usable but is not cached as a complete check', async t => {
  const mock = t.mock.method(globalThis, 'fetch', async () => json(envelope('partial', {
    public_addresses: ['8.8.8.8']
  })))
  const first = await getDiscovery('partial.example.com')
  assert.equal(first.api.status, 'partial')
  assert.deepEqual(first.public_addresses, ['8.8.8.8'])
  await getDiscovery('partial.example.com')
  assert.equal(mock.mock.callCount(), 2)
})

test('HTTP errors still throw with keepReport enabled, even without a JSON body', async t => {
  t.mock.method(globalThis, 'fetch', async () => new Response('Too many requests', { status: 429 }))
  await assert.rejects(apiRequest('/api/test', { keepReport: true }), {
    code: 'RATE_LIMITED', apiStatus: 'rate_limited', status: 429
  })
})

test('request failures invalidate short-lived reuse and record exactly one error observation', async t => {
  const host = 'invalid-response.example.com'
  const path = '/api/dns-comparison/' + host
  const cases = [
    [async () => { throw new TypeError('Network failure') }, 'NETWORK_ERROR'],
    [async () => new Response('invalid', { headers: { 'content-type': 'application/json' } }), 'INVALID_RESPONSE'],
    [async () => new Response('<html>Unexpected response</html>', { headers: { 'content-type': 'text/html' } }), 'INVALID_RESPONSE'],
    [async () => json({ unexpected: true }), 'INVALID_RESPONSE'],
    [async () => json(envelope('blocked'), 403), 'BLOCKED']
  ]
  const fetch = t.mock.method(globalThis, 'fetch', cases[0][0])
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  for (const [request, code] of cases) {
    setAnalysisInvestigation(host, { reset: true })
    beginAnalysisRequest(path).publish(unpackReport(envelope('ok', {}, { checked_at: new Date().toISOString() })))
    assert.ok(recentReportRequest(path))
    fetch.mock.mockImplementation(request)
    await assert.rejects(apiRequest(path), { code })
    assert.equal(recentReportRequest(path), null, code)
    assert.equal(collectedSnapshot(host).calls, 2, code)
    const failures = collectedSnapshot(host).results.filter(row => row.observation === 2)
    assert.ok(failures.length > 0)
    assert.ok(failures.every(row => row.error?.code === code))
  }
})

test('terminal API outcomes publish the original report once with or without keepReport', async t => {
  const host = 'terminal-response.example.com'
  const path = '/api/dns-comparison/' + host
  const body = envelope('unavailable', {}, { target: host, source: 'Synthetic DNS provider' })
  t.mock.method(globalThis, 'fetch', async () => json(body))
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  for (const keepReport of [false, true]) {
    setAnalysisInvestigation(host, { reset: true })
    beginAnalysisRequest(path).publish(unpackReport(envelope('ok', {}, { checked_at: new Date().toISOString() })))
    if (keepReport) {
      assert.equal((await apiRequest(path, { keepReport })).api.status, 'unavailable')
    } else {
      await assert.rejects(apiRequest(path, { keepReport }), { apiStatus: 'unavailable', code: 'UNAVAILABLE' })
    }
    const snapshot = collectedSnapshot(host)
    assert.equal(snapshot.calls, 2)
    const terminal = snapshot.results.filter(row => row.observation === 2)
    assert.ok(terminal.length > 0)
    assert.ok(terminal.every(result => result.source === body.source))
    assert.equal(recentReportRequest(path), null)
  }
})

test('a stale request cannot update or invalidate a new investigation cache or journal', async t => {
  const host = 'generation.example.com'
  const path = '/api/dns-comparison/' + host
  const reply = marker => json(envelope('ok', { marker }, { target: host, checked_at: new Date().toISOString() }))
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  for (const rejectLate of [false, true]) {
    setAnalysisInvestigation(host, { reset: true })
    let settle, fail
    const deferred = new Promise((resolve, reject) => { settle = resolve; fail = reject })
    let calls = 0
    const fetch = t.mock.method(globalThis, 'fetch', () => ++calls === 1 ? deferred : Promise.resolve(reply('current')))
    const old = apiRequest(path)
    setAnalysisInvestigation('another.example.com')
    setAnalysisInvestigation(host)
    await apiRequest(path)
    if (rejectLate) {
      fail(new TypeError('Late network failure'))
      await assert.rejects(old, { code: 'NETWORK_ERROR' })
    } else {
      settle(reply('old'))
      await old
    }
    assert.equal(recentReportRequest(path).marker, 'current')
    assert.equal(collectedSnapshot(host).calls, 1)
    fetch.mock.restore()
  }
})

test('POST requests forward their body without reading or writing the report reuse cache', async t => {
  const path = '/api/subdomains/example.com/verify'
  const body = JSON.stringify({ hostnames: ['a.example.com'] })
  setAnalysisInvestigation(null, { reset: true })
  t.after(() => setAnalysisInvestigation(null, { reset: true }))
  const fetch = t.mock.method(globalThis, 'fetch', async () => json(envelope('ok', {}, { checked_at: new Date().toISOString() })))
  await apiRequest(path, { method: 'POST', body, headers: { 'Content-Type': 'application/json' } })
  assert.equal(fetch.mock.calls[0].arguments[1].method, 'POST')
  assert.equal(fetch.mock.calls[0].arguments[1].body, body)
  assert.equal(recentReportRequest(path), null)
})
