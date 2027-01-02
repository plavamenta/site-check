import test from 'node:test'
import assert from 'node:assert/strict'
import { resultMatches, reputationCoverage, reputationExportRows, resultKey } from '../src/utils/iocReputation.js'

const candidate = { indicator_id: 'id', type: 'domain', value: 'example[.]com' }
const snapshotId = 'snapshot'
const checked_at = '2026-12-02T12:00:00Z'
const report = { snapshot_id: snapshotId, indicator_id: 'id', type: 'domain', value: candidate.value,
  provider: 'VirusTotal', metrics: { malicious: 0, undetected: 1 }, event_at: '2026-11-01T00:00:00Z',
  api: { source: 'VirusTotal', target: candidate.value, status: 'ok', cached: false, checked_at } }

test('lookup responses must match the selected candidate, snapshot and provider', () => {
  assert.equal(resultMatches(report, snapshotId, candidate, 'VirusTotal'), true)
  assert.equal(resultMatches(report, 'old', candidate, 'VirusTotal'), false)
  assert.equal(resultMatches(report, snapshotId, candidate, 'ThreatFox'), false)
  assert.equal(resultMatches(report, snapshotId, { ...candidate, value: 'other[.]com' }, 'VirusTotal'), false)
})

test('provider coverage reflects only manual attempts and preserves failures', () => {
  assert.equal(reputationCoverage({}).status, 'not_checked')
  assert.equal(reputationCoverage({}, true).status, 'checking')
  const key = resultKey('id', 'VirusTotal')
  const entries = { [key]: { candidate, provider: 'VirusTotal', report } }
  assert.equal(reputationCoverage(entries).status, 'observed')
  entries[resultKey('id', 'ThreatFox')] = { candidate, provider: 'ThreatFox', error: 'Rejected' }
  const summary = reputationCoverage(entries)
  assert.equal(summary.status, 'partial')
  assert.equal(summary.lastChecked, checked_at)
  assert.equal(summary.incomplete, 1)
  assert.equal(reputationExportRows(entries)[0].cached, false)
  assert.equal(reputationExportRows(entries)[1].error, 'Rejected')
  assert.equal(reputationExportRows(entries)[0].event_at, report.event_at)
})

test('typed IOC provider failure agrees across panel coverage and export', () => {
  const failure = { apiStatus: 'rate_limited', code: 'RATE_LIMITED', message: 'Quota exceeded' }
  const entries = { [resultKey('id', 'VirusTotal')]: { candidate, provider: 'VirusTotal', error: failure.message, failure } }
  assert.equal(reputationCoverage(entries).status, 'rate_limited')
  assert.equal(reputationCoverage(entries).incomplete, 1)
  assert.equal(reputationExportRows(entries)[0].status, 'rate_limited')
  assert.equal(reputationExportRows(entries)[0].error, failure.message)
})
