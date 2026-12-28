import test from 'node:test'
import assert from 'node:assert/strict'
import { CHECK_ALL_PLANS, runCheckPlan } from '../src/utils/checkAll.js'
import { paginateFindings } from '../src/utils/findingPagination.js'
import { TAB_ACCENTS, coverageAccent, metricAccent } from '../src/utils/overviewAccents.js'

test('Check all covers all implemented workspace tabs, without duplicating bundled checks or automated unbounded scans', () => {
  assert.deepEqual(Object.keys(CHECK_ALL_PLANS).sort(), ['client-side', 'discovery', 'general', 'network', 'server-side', 'threat-hunting'])
  assert.deepEqual(CHECK_ALL_PLANS['server-side'].map(([id]) => id), ['headers', 'cors', 'preflight', 'preload', 'documents', 'tls'])
  assert.deepEqual(CHECK_ALL_PLANS.discovery.map(([id]) => id), ['addresses', 'subfinder', 'verification', 'wildcard', 'cname', 'reverse', 'storage-dns', 'storage-content'])
  assert.deepEqual(CHECK_ALL_PLANS['threat-hunting'].map(([id]) => id), ['inventory'])
  for (const plan of Object.values(CHECK_ALL_PLANS)) assert.equal(new Set(plan.map(([id]) => id)).size, plan.length)
})

test('batch waits for mounted/idle actions, reuses auto checks, and continues in order after errors', async () => {
  const calls = []
  const steps = new Map([
    ['auto', { busy: true }],
    ['first', { run: async () => calls.push('first') }],
    ['error', { run: async () => { calls.push('error'); throw Error('mock') } }],
    ['last', { run: async () => calls.push('last') }]
  ])
  const result = await runCheckPlan([['auto', 'Auto'], ['first', 'First'], ['error', 'Error'], ['last', 'Last']],
    id => steps.get(id), { wait: async () => { steps.set('auto', { busy: false }) } })
  assert.deepEqual(calls, ['first', 'error', 'last'])
  assert.deepEqual(result.map(row => row.status), ['reused', 'attempted', 'failed', 'attempted'])
})

test('missing targets or registrations are skipped, never invoked or marked passed', async () => {
  const result = await runCheckPlan([['missing', 'Missing'], ['noip', 'No IP']],
    id => id === 'noip' ? { skipReason: 'No public IP available', run: () => assert.fail('Must not run') } : null,
    { registrationWait: 0, wait: async () => {} })
  assert.deepEqual(result.map(row => row.status), ['skipped', 'skipped'])
})

test('aborting a batch stops remaining steps without switching scope', async () => {
  const controller = new AbortController()
  const result = await runCheckPlan([['first', 'First'], ['next', 'Next']],
    id => ({ run: async () => { assert.equal(id, 'first'); controller.abort() } }),
    { signal: controller.signal, wait: async () => {} })
  assert.equal(result.length, 1)
})

test('Findings are shown three per page; export source is never truncated', () => {
  const findings = Array.from({ length: 8 }, (_, i) => ({ id: i }))
  assert.deepEqual(paginateFindings(findings, 1).visible.map(row => row.id), [0, 1, 2])
  assert.deepEqual(paginateFindings(findings, 2).visible.map(row => row.id), [3, 4, 5])
  assert.deepEqual(paginateFindings(findings, 99).visible.map(row => row.id), [6, 7])
  assert.equal(findings.length, 8)
  assert.equal(paginateFindings([], 5).page, 1)
})

test('overview colors match the menu and coverage uses actual detail panel accents', () => {
  assert.equal(TAB_ACCENTS.general, '#F2D479')
  assert.equal(TAB_ACCENTS.discovery, '#66D9C7')
  assert.equal(TAB_ACCENTS.network, '#84B8ED')
  assert.equal(TAB_ACCENTS['server-side'], '#B2A0E8')
  assert.equal(coverageAccent('general', 'domain-dns-security'), '#F38C9B')
  assert.equal(coverageAccent('server-side', 'cors'), '#C597D5')
  for (const tab of ['general', 'discovery', 'network', 'client-side']) {
    assert.equal(new Set([0, 1, 2, 3].map(index => metricAccent(tab, index))).size, 4)
  }
})
