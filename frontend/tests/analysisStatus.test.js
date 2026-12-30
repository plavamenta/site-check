import test from 'node:test'
import assert from 'node:assert/strict'
import { analysisCheckSnapshot, lastAnalysisTime, reportTime, reportStatus, summarizeChecks, summarizeStoredReports, tabCoverage, startedLabel, OPTIONAL_CHECKS, STATUS_LABELS } from '../src/utils/analysisStatus.js'
import { ApiError } from '../src/api/client.js'
import { ALL_REPORT_ITEMS } from '../src/utils/reportDefinitions.js'

test('all unvisited implemented checks are initially unchecked; future hunting steps remain not implemented', () => {
  for (const tab of ['general', 'discovery', 'network', 'reputation', 'server-side', 'client-side']) {
    const summary = summarizeChecks(tabCoverage(tab))
    assert.equal(summary.status, 'not_checked')
    assert.equal(summary.attempted, false)
    assert.equal(summary.lastChecked, null)
  }
  assert.equal(summarizeChecks(tabCoverage('threat-hunting')).status, 'not_checked')
  assert.deepEqual(tabCoverage('threat-hunting').map(row => row.status), ['not_checked', 'not_checked', 'not_checked', 'not_checked', 'not_checked', 'not_checked', 'not_checked', 'not_checked', 'not_available'])
})

test('API status is not confused with provider-specific findings', () => {
  assert.equal(reportStatus({ status: 'potential_dangling', api: {status: 'ok'} }), 'observed')
  assert.equal(reportStatus({ status: 'ok', api: {status: 'blocked'} }), 'blocked')
  assert.equal(reportStatus({ api: {status: 'no_data'} }), 'no_data')
  assert.equal(reportStatus({ api: {status: 'rate_limited'} }, { error: 'Rate limited' }), 'rate_limited')
  assert.equal(reportStatus({}), 'unavailable')
  assert.equal(reportStatus(null, {error: 'Unreachable'}), 'error')
  assert.equal(reportStatus({api: {status: 'ok'}}, {loading: true}), 'checking')
})

test('failed checks do not become observed or confirmed no data', () => {
  const coverage = tabCoverage('discovery', {subfinder: {status: 'unavailable'}})
  const summary = summarizeChecks(coverage)
  assert.equal(summary.status, 'unavailable')
  assert.equal(summary.observed, 0)
  assert.equal(summary.incomplete, 1)
  assert.equal(summary.unchecked, coverage.length - 1)
})

test('mixed and incomplete checks remain partial, in-progress checks take precedence', () => {
  const checks = {subfinder: {status: 'observed'}, verification: {status: 'partial'}}
  assert.equal(summarizeChecks(tabCoverage('discovery', checks)).status, 'partial')
  checks.cname = {status: 'checking'}
  assert.equal(summarizeChecks(tabCoverage('discovery', checks)).status, 'checking')
  assert.equal(summarizeChecks(tabCoverage('discovery', {subfinder: {status: 'no_data'}})).status, 'started')
  assert.equal(summarizeChecks([{status: 'no_data'}]).status, 'no_data')
})

test('last analysis uses actual newest validated provider timestamp, not event date or wall clock', () => {
  const a = '2026-12-25T08:30:00Z'
  const b = '2026-12-25T10:00:00+01:00'
  assert.equal(lastAnalysisTime(null, 'bad', [a, b]), b)
  assert.equal(reportTime({api: {checked_at: a}, last_seen: '2090-01-01'}), a)
  assert.equal(summarizeChecks(tabCoverage('network', {bgp: {status: 'observed', checkedAt: b}, base: {status: 'observed', checkedAt: a}})).lastChecked, b)
  assert.equal(lastAnalysisTime('bad', null), null)
})

test('stored reports distinguish real evidence from failed enrichment and use latest time', () => {
  const checkedAt = '2026-12-25T10:00:00Z'
  assert.deepEqual(summarizeStoredReports({}), {status: 'not_checked', checkedAt: null})
  assert.deepEqual(summarizeStoredReports({
    a: {report: {api: {status: 'ok', checked_at: checkedAt}}},
    b: {error: 'Lookup failed'}
  }), {status: 'partial', checkedAt, reason: 'Lookup failed.'})
})

test('a module turns green only when every required check has run', () => {
  const done = id => ({ [id]: { status: 'observed' } })
  const one = summarizeChecks(tabCoverage('general', done('registration')))
  assert.equal(one.status, 'started')
  assert.equal(startedLabel(one), 'Started 1 of 7')
  const required = Object.assign({}, ...['virustotal-domain', 'virustotal-url', 'abuse', 'urlhaus', 'urlscan'].map(done))
  const reputation = summarizeChecks(tabCoverage('reputation', required))
  assert.equal(reputation.status, 'observed', 'optional ThreatFox checks are not required')
})

test('checking one of several targets is not a completed section', () => {
  const report = { api: { status: 'ok', checked_at: '2026-12-30T10:00:00Z' } }
  assert.deepEqual(summarizeStoredReports({ a: { report }, b: undefined, c: undefined }),
    { status: 'started', checkedAt: '2026-12-30T10:00:00Z', detail: '1 of 3 checked' })
  assert.equal(summarizeStoredReports({ a: { report } }, 4).detail, '1 of 4 checked')
  assert.equal(summarizeStoredReports({ a: { report }, b: { report } }).status, 'observed')
})

test('optional checks match the optional report sections', () => {
  const optional = ALL_REPORT_ITEMS.filter(item => item.optional).map(item => item.key)
  assert.deepEqual([...OPTIONAL_CHECKS].sort(), optional.sort())
})

test('the unimplemented ML module is not available and left out of the counter', () => {
  const rows = tabCoverage('threat-hunting')
  assert.equal(rows.find(row => row.id === 'ml').status, 'not_available')
  assert.equal(STATUS_LABELS.not_available, 'Not available')
  assert.equal(summarizeChecks(rows).total, 8)
})

test('registered check snapshots retain report metadata and typed failure reasons', () => {
  const checked_at = '2026-12-30T12:00:00Z'
  const report = { status: 'found', api: { status: 'ok', checked_at, cached: true, target: 'example.com' } }
  const failure = new ApiError('Provider quota reached', { code: 'RATE_LIMITED', apiStatus: 'rate_limited' })
  const findings = [{ severity: 'Review', title: 'Example' }]
  assert.deepEqual(analysisCheckSnapshot(report, { findings }), {
    status: 'observed', checkedAt: checked_at, detail: null, findingsJSON: JSON.stringify(findings),
    cached: true, target: 'example.com', reason: null
  })
  assert.equal(analysisCheckSnapshot(report, { loading: true, failure }).status, 'checking')
  assert.equal(analysisCheckSnapshot(report, { failure }).status, 'partial')
  assert.equal(analysisCheckSnapshot(report, { failure }).reason, 'Provider quota reached.')
  assert.equal(analysisCheckSnapshot(null, { failure }).status, 'rate_limited')
  assert.equal(analysisCheckSnapshot(null, { failure }).reason, 'Provider quota reached.')
  assert.equal(analysisCheckSnapshot(null).status, 'not_checked')
  assert.equal(analysisCheckSnapshot(null).reason, null)
})

test('a section-specific coverage status retains the original report metadata', () => {
  const raw = { api: { status: 'ok', checked_at: '2026-12-30T12:00:00Z', cached: false, target: 'https://example.com/' } }
  const registered = analysisCheckSnapshot(raw, { status: 'partial', reason: 'Incomplete response evidence.', detail: 'Sampled URL' })
  assert.equal(registered.status, 'partial')
  assert.equal(registered.reason, 'Incomplete response evidence.')
  assert.equal(registered.checkedAt, raw.api.checked_at)
  assert.equal(registered.target, raw.api.target)
  assert.equal(registered.cached, false)
  assert.equal(registered.detail, 'Sampled URL')
})

test('persisted per-IP failures retain their API outcome without becoming successful reports', () => {
  const failure = { apiStatus: 'rate_limited', code: 'RATE_LIMITED', message: 'Provider quota reached' }
  const entries = { '192.0.2.1': { error: failure.message, failure } }
  const restored = JSON.parse(JSON.stringify(entries))
  assert.deepEqual(summarizeStoredReports(restored), {
    status: 'rate_limited', checkedAt: null, reason: 'Provider quota reached.'
  })
  // Previously stored string-only failures still work.
  assert.equal(summarizeStoredReports({ '192.0.2.1': { error: 'Lookup failed' } }).status, 'error')
})
