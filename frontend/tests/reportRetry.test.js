import test from 'node:test'
import assert from 'node:assert/strict'
import { runReport } from '../src/utils/reportPlan.js'
import { ALL_REPORT_ITEMS } from '../src/utils/reportDefinitions.js'
import { retryableRows, retryPlan, mergeRetry, mergeTransfer } from '../src/utils/reportRetry.js'
import { needsRetry, retryStep, statusReason } from '../src/utils/retry.js'
import { stepFor } from '../src/utils/checkAll.js'

const item = key => ALL_REPORT_ITEMS.find(i => i.key === key)
const api = (over = {}) => ({ status: 'ok', warnings: [], checked_at: '2026-12-30T10:00:00Z', cached: false, source: 'test', ...over })
const context = { domain: 'example.com', scope: 'example.com', targetURL: 'https://example.com/', query: 'path=%2F&scheme=https' }

test('a report retry repeats only failed checks and keeps the successful ones', async () => {
  const sent = []
  let broken = true
  const request = async url => {
    sent.push(url)
    if (url.includes('certificate-history') && broken) throw Object.assign(new Error('crt.sh timed out'), { apiStatus: 'unavailable' })
    return url.includes('certificate-history') ? { certificates: [{ id: 1 }], api: api() } : { records: [{ type: 'A' }], api: api() }
  }
  const items = [item('general:dns'), item('general:ct')]
  const first = await runReport(items, context, { request, recent: () => null })
  assert.deepEqual(retryableRows(first).map(row => row.key), ['general:ct'])
  assert.match(statusReason('unavailable', { report: retryableRows(first)[0] }), /timed out/)

  broken = false
  sent.length = 0
  const keys = ['general:ct']
  let evidence
  const second = await runReport(retryPlan(first, keys), context, { request, recent: () => null, retry: true, onTransfer: value => { evidence = value } })
  assert.equal(sent.length, 1)
  assert.match(sent[0], /certificate-history\?refresh=true$/)
  const merged = mergeRetry(first, second, keys)
  assert.equal(merged.results[0], first.results[0])
  assert.equal(merged.results[1].status, 'ok')
  assert.deepEqual(retryableRows(merged), [])
  assert.equal(Object.keys(mergeTransfer({ domain: 'example.com', scope: 'example.com', targetURL: context.targetURL, responses: { '/api/kept': {} }, inventory: evidence.inventory }, evidence, merged).responses).length, 2)
})

test('a worse retry result never replaces a partial one', () => {
  const previous = { results: [{ key: 'general:ct', status: 'partial', warnings: [], data: { kept: true } }] }
  const merged = mergeRetry(previous, { generated_at: 'now', results: [{ key: 'general:ct', status: 'error', data: {} }] }, ['general:ct'])
  assert.equal(merged.results[0].data.kept, true)
  assert.match(merged.results[0].warnings[0], /did not return a better result/)
})

test('workspace and report use one definition of failed, its reason and its retry', () => {
  assert.equal(needsRetry('partial'), true)
  assert.equal(needsRetry('no_data'), false)
  assert.equal(statusReason('rate_limited'), 'The provider request limit was reached.')
  assert.equal(statusReason('partial', { report: { api: { warnings: ['Page response was truncated'] } } }), 'Page response was truncated.')
  assert.equal(retryStep('general', 'tls'), 'base')
  assert.equal(retryStep('client-side', 'forms'), 'html')
  assert.equal(retryStep('threat-hunting', 'ioc-reputation'), null)
  const step = { run: () => 'run', retry: () => 'retry', skipReason: 'Domain lookup failed' }
  assert.equal(stepFor(step, false), step)
  assert.deepEqual([stepFor(step, true).run(), stepFor(step, true).skipReason], ['retry', null])
})
