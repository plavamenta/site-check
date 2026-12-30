import test from 'node:test'
import assert from 'node:assert/strict'
import { CHECKS, panelCoverage, reportStatus, summarizeChecks, tabCoverage } from '../src/utils/analysisStatus.js'
import { ALL_REPORT_ITEMS, projectResult, reportContext } from '../src/utils/reportDefinitions.js'
import { summaryChecks } from '../src/utils/investigationSummary.js'
import { webSectionStatus } from '../src/utils/webSectionStatus.js'
import { runReport } from '../src/utils/reportPlan.js'

const timestamp = '2026-12-30T12:00:00Z'
const envelope = (data, status = 'ok') => ({
  ...data, api: { status, target: 'example.com', source: 'Fixture', checked_at: timestamp, cached: false, warnings: [],
    error: ['blocked', 'unavailable', 'error'].includes(status) ? { code: 'FAILED', message: 'Failed' } : null }
})
const headers = envelope({ status: 'ok', security_headers: [], cookie_security: { cookies: [] }, response_policies: { cache_control: {} },
  response_insights: { information_disclosure: { headers: [] } }, https_redirects: { http: { completed: true }, https: { completed: true } } })
const client = envelope({ status: 'ok', summary: {}, scripts: [{ scope: 'same_origin' }], event_handlers: [],
  dependencies: [], libraries: [], external_hosts: [], mixed_content: [], forms: [], iframes: [], websockets: [], tracking: [], meta_refresh: [] })
const context = reportContext('example.com', 'example.com', 'https://example.com/page?secret=private#anchor')
const selected = (tab, ids) => ALL_REPORT_ITEMS.filter(item => item.tab === tab && (!ids || ids.includes(item.id)))
const liveCoverage = (tab, ids, raw) => tabCoverage(tab, Object.fromEntries(ids.map(id => [id, { status: reportStatus({ status: webSectionStatus(tab, id, raw) }) }])))

test('every implemented coverage section has a corresponding Report Builder item, and planned features do not count', () => {
  for (const [tab, checks] of Object.entries(CHECKS)) {
    const ids = checks.filter(([id]) => id !== 'ml').map(([id]) => id).sort()
    assert.deepEqual(ids, selected(tab).map(item => item.id).sort(), tab)
    assert.equal(summarizeChecks(tabCoverage(tab)).total, ids.length)
  }
  assert.equal(summarizeChecks(tabCoverage('server-side')).total, 9)
  assert.equal(summarizeChecks(tabCoverage('client-side')).total, 9)
  assert.equal(summarizeChecks(Object.keys(CHECKS).flatMap(tab => tabCoverage(tab))).total, 53)
})

test('one server header request completes four of nine sections in the tabs, report and summary', async () => {
  const ids = ['headers', 'redirects', 'policies', 'information']
  const live = liveCoverage('server-side', ids, headers)
  assert.equal(summarizeChecks(live).observed, 4)
  assert.equal(summarizeChecks(live).status, 'partial')
  let requests = 0
  const report = await runReport(selected('server-side', ids), context, {
    recent: () => null, request: async () => { requests++; return headers }
  })
  assert.equal(requests, 1)
  assert.ok(report.results.every(result => result.status === 'ok'))
  const registered = summaryChecks({}, report, context.domain, context.scope)['server-side']
  assert.deepEqual(tabCoverage('server-side', registered).map(row => row.status), live.map(row => row.status))
  assert.equal(panelCoverage('web-panel-cookies', { 'server-side': registered })[0].status, 'observed')
  assert.equal(panelCoverage('web-panel-policies', { 'server-side': registered })[0].id, 'policies')
  assert.equal(panelCoverage('web-panel-information', { 'server-side': registered })[0].id, 'information')
})

test('one HTML request completes all eight report sections, including empty observations', async () => {
  const ids = selected('client-side').filter(item => item.id !== 'resource-intelligence').map(item => item.id)
  const live = liveCoverage('client-side', ids, client)
  assert.equal(summarizeChecks(live).observed, 8)
  assert.equal(live.find(row => row.id === 'forms').status, 'no_data')
  let requests = 0
  const report = await runReport(selected('client-side', ids), context, {
    recent: () => null, request: async () => { requests++; return client }
  })
  assert.equal(requests, 1)
  const registered = summaryChecks({}, report, context.domain, context.scope)['client-side']
  assert.deepEqual(tabCoverage('client-side', registered).map(row => row.status), live.map(row => row.status))
  for (const [panel, id] of [['client-handlers','html'], ['client-libraries','dependencies'], ['client-mixed','resources']]) {
    assert.equal(panelCoverage(panel, { 'client-side': registered })[0].id, id)
  }
})

test('a partial or absent response is never presented as complete or no data', () => {
  const partial = envelope({ ...client, truncated: true, status: 'partial' }, 'partial')
  const form = selected('client-side', ['forms'])[0]
  assert.equal(webSectionStatus('client-side', 'forms', partial), 'partial')
  assert.equal(projectResult(form, partial).status, 'partial')
  const absent = envelope({ summary: {}, status: 'ok' })
  assert.equal(webSectionStatus('client-side', 'forms', absent), 'unavailable')
  assert.equal(projectResult(form, absent).status, 'unavailable')
  const blocked = envelope({ status: 'partial', http_status: 403, security_headers: null, cookie_security: null,
    response_policies: null, response_insights: { information_disclosure: { headers: [] } },
    https_redirects: { http: { completed: true }, https: { completed: true } } }, 'blocked')
  for (const id of ['headers','redirects','policies','information']) {
    const expected = { headers: 'blocked', redirects: 'ok', policies: 'blocked', information: 'partial' }[id]
    assert.equal(webSectionStatus('server-side', id, blocked), expected)
    assert.equal(projectResult(selected('server-side', [id])[0], blocked).status, expected)
  }
})

test('normalization metadata in report context contains no query or fragment values', () => {
  assert.equal(context.targetURL, 'https://example.com/page')
  assert.equal(context.omittedQuery, true)
  assert.equal(context.omittedFragment, true)
  assert.equal(context.query, 'path=%2Fpage&scheme=https')
  assert.ok(!JSON.stringify(context).includes('private'))
  assert.ok(!JSON.stringify(context).includes('anchor'))
})

test('explicit resource analysis is a distinct ninth client section and is not credited to the HTML call', async () => {
  const item = selected('client-side', ['resource-intelligence'])[0]
  const raw = envelope({ status: 'ok', summary: {}, scripts: [], external_resources: [], service_workers: [] })
  assert.equal(webSectionStatus('client-side', item.id, client), 'unavailable')
  assert.equal(projectResult(item, raw).status, 'ok')
  const report = await runReport([item], context, { recent: () => null, request: async path => {
    assert.match(path, /\/api\/client-side\/resources\/example.com/)
    return raw
  } })
  assert.equal(report.results[0].status, 'ok')
})
