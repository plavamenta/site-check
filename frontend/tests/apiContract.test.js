import { test } from 'node:test'
import assert from 'node:assert/strict'
import { apiRequest, unpackReport } from '../src/api/client.js'
import { getDiscovery } from '../src/api/discovery.js'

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
