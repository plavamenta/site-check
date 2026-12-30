import assert from 'node:assert/strict'
import { test } from 'node:test'
import { certificateValidity, certificateExpirationStatus, endpointExpirySummary, expirationStatus } from '../src/utils/expiration.js'
import { currentDNSMatch, filterHistory } from '../src/utils/history.js'

const now = Date.parse('2026-12-24T12:00:00Z')
test('expiry thresholds, time zones and same-day expiry', () => {
  assert.deepEqual(expirationStatus('2026-12-24', now), { status: 'critical', days: 0 })
  assert.equal(expirationStatus('2026-12-31T12:00:00Z', now).status, 'critical')
  assert.equal(expirationStatus('2027-01-01T12:00:00Z', now).status, 'soon')
  assert.equal(expirationStatus('2027-01-23T12:00:00Z', now).status, 'soon')
  assert.equal(expirationStatus('2027-01-24T12:00:00Z', now).status, 'later')
  assert.equal(expirationStatus('2026-12-24T12:59:59+01:00', now).status, 'expired')
  assert.equal(expirationStatus('2026-12-23', now).days, -1)
  assert.equal(expirationStatus('2026-12-24T12:00:00Z', now).status, 'expired')
})

test('unknown dates never become valid or expired', () => {
  for (const date of [null, undefined, '', 'invalid', '2026-02-30', '2026-01-01T12:00:00']) {
    assert.deepEqual(expirationStatus(date, now), { status: 'unknown', days: null })
  }
})

test('CT validity is a period only', () => {
  assert.equal(certificateValidity('2026-01-01T00:00:00Z', '2027-01-01T00:00:00Z', now), 'within')
  assert.equal(certificateValidity('2026-12-25T00:00:00Z', '2027-01-01T00:00:00Z', now), 'future')
  assert.equal(certificateValidity('2026-01-01T00:00:00Z', '2026-12-24T12:00:00Z', now), 'expired')
  assert.equal(certificateValidity(null, '2027-01-01T00:00:00Z', now), 'unknown')
})

test('TLS summary flags worst endpoint, not just the selected healthy certificate', () => {
  const endpoints = [
    { ip: '192.0.2.1', ssl: { expiration_date: '2027-02-01' } },
    { ip: '192.0.2.2', ssl: { expiration_date: '2026-12-23' } },
    { ip: '192.0.2.3', ssl: {} }
  ]
  const summary = endpointExpirySummary(endpoints, now)
  assert.equal(summary.status, 'expired')
  assert.equal(summary.count, 1)
  assert.equal(summary.entries.length, 3)
  assert.equal(endpointExpirySummary([], now).status, 'unknown')
})


test('certificate warning and critical thresholds scale with validity, while long certificates retain the caps', () => {
  const start = '2026-01-01T00:00:00Z'
  const end = '2026-04-01T00:00:00Z' // 90 days
  const check = days => certificateExpirationStatus(start, end, Date.parse(end) - days * 86400000)
  assert.deepEqual(check(24), { status: 'later', days: 24 })
  assert.equal(check(18).status, 'soon')
  assert.equal(check(4.5).status, 'critical')
  assert.equal(check(4.51).status, 'soon')
  assert.equal(check(0).status, 'expired')
  const longEnd = '2027-01-01T00:00:00Z'
  assert.equal(certificateExpirationStatus(start, longEnd, Date.parse(longEnd) - 31*86400000).status, 'later')
  assert.equal(certificateExpirationStatus(start, longEnd, Date.parse(longEnd) - 30*86400000).status, 'soon')
  assert.equal(certificateExpirationStatus(start, longEnd, Date.parse(longEnd) - 7*86400000).status, 'critical')
  assert.equal(certificateExpirationStatus(null, end, Date.parse(end) - 24*86400000).status, 'soon')
  assert.equal(certificateExpirationStatus('bad', end, Date.parse(end) - 24*86400000).status, 'soon')
  assert.equal(certificateExpirationStatus(start, null, now).status, 'unknown')
  assert.equal(endpointExpirySummary([{ ip: '192.0.2.1', ssl: { valid_from: start, expiration_date: end } }], Date.parse(end) - 24*86400000).status, 'later')
})

test('DNS history distinguishes current match, absent observation and incomplete lookup', () => {
  const data = {
    domain: 'example.com', ipv4: ['192.0.2.1'], ipv6: ['2001:db8::1'],
    dns_address_status: { ipv4: 'ok', ipv6: 'partial' }
  }
  assert.equal(currentDNSMatch('192.0.2.1', data, 'example.com'), 'match')
  assert.equal(currentDNSMatch('192.0.2.2', data, 'example.com'), 'not_observed')
  assert.equal(currentDNSMatch('2001:0db8:0:0:0:0:0:1', data, 'example.com'), 'match')
  assert.equal(currentDNSMatch('2001:db8::2', data, 'example.com'), 'unknown')
  assert.equal(currentDNSMatch('192.0.2.1', data, 'other.example.com'), 'unknown')
  assert.equal(currentDNSMatch('invalid', data, 'example.com'), 'unknown')
})

test('history filters search logged SAN/CN names including nested arrays', () => {
  const rows = [{ names: ['a.example.com'], issuer: 'CA One' }, { names: ['b.example.com'], issuer: 'CA Two' }]
  assert.deepEqual(filterHistory(rows, ' B.EXAMPLE ', row => [row.names, row.issuer]), [rows[1]])
  assert.deepEqual(filterHistory(rows, 'ca one', row => [row.names, row.issuer]), [rows[0]])
})
