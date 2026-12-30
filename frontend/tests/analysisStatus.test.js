import test from 'node:test'
import assert from 'node:assert/strict'
import { lastAnalysisTime, reportTime, reportStatus, summarizeChecks, summarizeStoredReports, tabCoverage } from '../src/utils/analysisStatus.js'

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
  assert.equal(summarizeChecks(tabCoverage('discovery', {subfinder: {status: 'no_data'}})).status, 'partial')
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
  }), {status: 'partial', checkedAt})
})
