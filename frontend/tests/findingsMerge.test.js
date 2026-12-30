import test from 'node:test'
import assert from 'node:assert/strict'
import { mergeFindings } from '../src/utils/investigationSummary.js'

const URL_A = 'https://example.com/'
const URL_B = 'https://example.com/login'
const at = hour => `2026-12-30T${hour}:00:00Z`
const context = { domain: 'example.com', scope: 'example.com' }
const row = (key, target, time, titles, status = 'ok') => ({ key, tab: key.split(':')[0], label: key, status, target, checked_at: at(time),
  data: { findings: titles.map(title => ({ title, severity: 'warning' })) } })
const report = (...results) => ({ target: 'example.com', target_url: URL_A, investigation_scope: 'example.com', results })
// A visited tab: the headers check of URL A ran at 10:00.
const checks = { 'server-side': { headers: { status: 'observed', target: URL_A, checkedAt: at('10') } } }
const overview = { 'server-side': { target: URL_A, checkedAt: at('10'), findings: [{ title: 'Old header finding', severity: 'warning', panel: 'web-panel-headers' }] } }
const titles = list => list.map(f => f.title).sort()

test('report findings of other checks survive earlier evidence for the same tab', () => {
  const merged = mergeFindings({ ...context, checks, overview, report: report(row('server-side:cors', URL_A, '09', ['CORS finding'])) })
  assert.deepEqual(titles(merged), ['CORS finding', 'Old header finding'])
})

test('the same check of another URL is a separate observation', () => {
  const merged = mergeFindings({ ...context, checks, overview, report: report(row('server-side:headers', URL_B, '09', ['Login page finding'])) })
  assert.deepEqual(titles(merged), ['Login page finding', 'Old header finding'])
  assert.equal(merged.find(f => f.title === 'Login page finding').target, URL_B)
})

test('for one check and URL the newer complete observation wins', () => {
  const newer = mergeFindings({ ...context, checks, overview, report: report(row('server-side:headers', URL_A, '11', ['New header finding'])) })
  assert.deepEqual(titles(newer), ['New header finding'])
  const older = mergeFindings({ ...context, checks, overview, report: report(row('server-side:headers', URL_A, '09', ['Earlier header finding'])) })
  assert.deepEqual(titles(older), ['Old header finding'])
  const partial = mergeFindings({ ...context, checks, overview, report: report(row('server-side:headers', URL_A, '11', ['Partial finding'], 'partial')) })
  assert.deepEqual(titles(partial), ['Old header finding', 'Partial finding'], 'a partial observation replaces nothing')
})

test('the same observation is listed once and other scopes are left out', () => {
  const same = mergeFindings({ ...context, checks, overview, report: report(row('server-side:headers', URL_A, '10', ['Old header finding'])) })
  assert.equal(same.length, 1)
  const other = { ...report(row('discovery:storage-content', 'sub.example.com', '11', ['Bucket finding'])), investigation_scope: 'sub.example.com' }
  assert.deepEqual(mergeFindings({ ...context, report: other }), [])
})
