import test from 'node:test'
import assert from 'node:assert/strict'
import { classifyPage, noteAvailability, siteWarning } from '../src/utils/siteAvailability.js'

const headers = host => '/api/server-side/headers/' + host + '?path=%2F&scheme=http'
const html = host => '/api/client-side/' + host + '?path=%2F&scheme=http'
const state = (url, report) => classifyPage(url, report)?.state ?? null
const failure = (code, message = 'Changed diagnostic message') => ({ api: { status: 'unavailable', error: { code, message } } })

test('only page responses say whether the site answers', () => {
  assert.equal(state(headers('a.test'), { http_status: 200 }), 'up')
  assert.equal(state(html('a.test'), { http_status: 403 }), 'refused')
  assert.equal(state(html('a.test'), { http_status: 404 }), 'missing')
  assert.equal(state(headers('a.test'), { http_status: 503 }), 'server_error')
  assert.equal(state(headers('a.test'), { http_status: 429 }), null)
  assert.equal(state(headers('a.test'), { http_status: 405 }), 'refused')
  assert.equal(state(headers('a.test'), { http_status: 503, api: { status: 'blocked' } }), 'refused')
  assert.equal(state(headers('a.test'), { http_status: null, https_redirects: {}, ...failure('CONNECTION_FAILED') }), 'unreachable')
  assert.equal(state(html('a.test'), failure('CONNECTION_FAILED')), 'unreachable')
  assert.equal(state('/api/domain/a.test', { http_status: 500 }), null)
  assert.equal(state('/api/client-side/resources/a.test?scheme=http', { http_status: 500 }), null)
})

test('a working other entry point, a blocked address or a busy worker is not an outage', () => {
  assert.equal(state(headers('a.test'), { https_redirects: { https_available: true }, ...failure('CONNECTION_FAILED') }), null)
  assert.equal(state(headers('a.test'), { https_redirects: { blocked_destination: true }, ...failure('CONNECTION_FAILED') }), null)
  assert.equal(state(html('a.test'), failure('WORKER_TIMEOUT')), null)
  assert.equal(state(html('a.test'), failure('TLS_FAILED')), 'certificate')
})

test('the newest answer wins and hosts are kept apart', () => {
  noteAvailability(headers('down.test'), { http_status: 403 })
  assert.equal(siteWarning('down.test').status, 403)
  assert.equal(siteWarning('down.test').url, 'http://down.test/')
  assert.equal(siteWarning('other.test'), null)
  assert.equal(siteWarning('down.test'), siteWarning('down.test'), 'stable snapshot for React')
  noteAvailability(html('down.test'), { http_status: 200 })
  assert.equal(siteWarning('down.test'), null)
  noteAvailability(html('tls.test'), failure('TLS_FAILED'))
  noteAvailability(headers('tls.test'), { https_redirects: {}, ...failure('CONNECTION_FAILED') })
  assert.equal(siteWarning('tls.test').state, 'certificate')
})

test('typed failures distinguish policy, timeout and transport failures without reading display text', () => {
  assert.equal(state(html('a.test'), { error: 'TLS connection or certificate verification failed', ...failure('WORKER_TIMEOUT') }), null)
  assert.equal(state(html('a.test'), { error: 'Unable to connect to the HTTP page', ...failure('POLICY_BLOCKED') }), null)
  assert.equal(state(headers('a.test'), failure('TIMEOUT')), null)
  assert.equal(state(headers('a.test'), failure('RESPONSE_UNAVAILABLE')), null)
  assert.equal(state(headers('a.test'), failure('DESTINATION_BLOCKED')), null)
  assert.equal(state(headers('a.test'), failure('TLS_FAILED')), 'certificate')
  assert.equal(state(headers('a.test'), { https_redirects: { http: { blocked: true } }, ...failure('CONNECTION_FAILED') }), null)
})
