import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mergeReversePage, groupReverseVerification } from '../src/utils/reverseIP.js'

import { isHostname } from '../src/utils/analysisTarget.js'

const ip = '8.8.8.8'
const row = (domain, last_seen = '2026-01-01T00:00:00Z') => ({ domain, last_seen, resolver: 'test' })
const report = (resolutions, next_cursor = null) => ({
  ip, resolutions, next_cursor, potentially_truncated: !!next_cursor, total_records: 88
})

test('provider pages merge by hostname keeping latest record and correct evidence page', () => {
  const first = mergeReversePage(null, report([row('a.example.com'), row('b.example.com')], 'next'), null, ip)
  const second = mergeReversePage(first, report([
    row('a.example.com', '2026-02-01T00:00:00Z'), row('c.example.net')
  ]), 'next', ip)
  assert.equal(second.rows.length, 3)
  assert.deepEqual(second.rows.map(r => r.domain), ['a.example.com', 'b.example.com', 'c.example.net'])
  assert.equal(second.rows[0].pageCursor, 'next')
  assert.deepEqual(groupReverseVerification(second.rows), [
    { cursor: 'next', hostnames: ['a.example.com', 'c.example.net'] },
    { cursor: null, hostnames: ['b.example.com'] }
  ])
  assert.equal(first.rows.length, 2)
  assert.equal(second.nextCursor, null)
  assert.equal(second.totalRecords, 88)
})

test('repeated cursors stop pagination without discarding collected results', () => {
  const first = mergeReversePage(null, report([row('a.example.com')], 'next'), null, ip)
  const second = mergeReversePage(first, report([row('b.example.com')], 'next'), 'next', ip)
  assert.equal(second.rows.length, 2)
  assert.equal(second.nextCursor, null)
  assert.equal(second.paginationIncomplete, true)
})

test('older duplicate retains original evidence page; DNS batch is bounded', () => {
  const first = mergeReversePage(null, report([row('a.example.com')], 'next'), null, ip)
  const second = mergeReversePage(first, report([row('a.example.com', null)]), 'next', ip)
  assert.equal(second.rows[0].pageCursor, null)
  const many = Array.from({ length: 20 }, (_, i) => ({ domain: i + '.example.com', pageCursor: null }))
  assert.equal(groupReverseVerification(many)[0].hostnames.length, 15)
})

test('unsafe or mismatched targets are not accepted as hostnames', () => {
  for (const name of ['https://example.com', 'example.com:443', 'example.com/path',
    'example.com#x', '*.example.com', '8.8.8.8', '../example.com', 'example.com@other.com']) {
    assert.equal(isHostname(name), false)
  }
  assert.equal(isHostname('app.example.com'), true)
  assert.throws(() => mergeReversePage(null, report([row('https://example.com')]), null, ip))
  assert.throws(() => mergeReversePage(null, { ...report([]), ip: '1.1.1.1' }, null, ip))
})
