import test from 'node:test'
import assert from 'node:assert/strict'
import { captureHunting, addPivot, capturePivot, caseExportRows, pivotHostname, workspaceRoute, saveCase, readCases, deleteCase, CASE_KEY } from '../src/utils/investigationCase.js'

const report = {
  hostname: 'example.com', target_url: 'https://example.com/shop?secret=yes',
  summary: { discovered: 1, collected: 1, unique_contents: 1 },
  scripts: [{ sha256: 'a'.repeat(64), status: 'collected', body: 'DO NOT SAVE' }],
  threat_findings: { scripts: [{ sha256: 'a'.repeat(64), references: [], findings: [{ rule_id: 'synthetic', review_priority: 'low' }] }] },
  ioc: { indicators: [] }, ioc_reputation: { snapshot_id: 'secret-token', candidates: [] },
}
const candidate = { type: 'domain', value: 'cdn[.]example[.]net', providers: ['VirusTotal'] }
function memoryStorage() {
  const storage = new Map()
  return { getItem: k => storage.get(k), setItem: (k, v) => storage.set(k, v) }
}

test('only eligible domain candidates can pivot to internal analysis routes', () => {
  assert.equal(pivotHostname(candidate), 'cdn.example.net')
  for (const c of [{ ...candidate, providers: [] }, { ...candidate, type: 'url' }, { ...candidate, value: 'localhost' }, { ...candidate, value: '8[.]8[.]8[.]8' }, { ...candidate, value: 'example.net/path' }]) {
    assert.equal(pivotHostname(c), null)
  }
  assert.equal(workspaceRoute('cdn.example.net', 'network'), '/scan/cdn.example.net/network')
  assert.throws(() => workspaceRoute('example.net', 'https://example.org/'))
})

test('capture, pivot, save, reload and export preserve scoped observations without raw bodies or snapshot tokens', () => {
  let investigation = captureHunting(null, report, {}, '2026-12-28T12:00:00Z')
  assert.equal(investigation.target_url, 'https://example.com/shop')
  investigation = addPivot(investigation, candidate, 'general')
  investigation = capturePivot(investigation, 'cdn.example.net', 'general', { coverage: [{ status: 'observed' }] })
  investigation = addPivot(investigation, candidate, 'network')
  assert.equal(investigation.pivots.length, 1)
  assert.equal(investigation.pivots[0].sections.general.coverage[0].status, 'observed')
  assert.equal(investigation.pivots[0].sections.network, null)
  assert.throws(() => capturePivot(investigation, 'other.example.net', 'general', {}))
  const storage = memoryStorage()
  saveCase(storage, investigation)
  const saved = readCases(storage)[0]
  assert.equal(saved.id, investigation.id)
  assert.equal(saved.root, 'example.com')
  assert.ok(!storage.getItem(CASE_KEY).includes('secret-token'))
  assert.ok(!storage.getItem(CASE_KEY).includes('DO NOT SAVE'))
  assert.ok(caseExportRows(saved).some(row => row[0] === 'Threat finding'))
  assert.ok(caseExportRows(saved).some(row => row[0] === 'Pivot network'))
  deleteCase(storage, saved.id)
  assert.deepEqual(readCases(storage), [])
})

test('new target creates distinct investigation; same target keeps pivot evidence', () => {
  const first = addPivot(captureHunting(null, report), candidate, 'general')
  assert.equal(captureHunting(first, report).id, first.id)
  assert.equal(captureHunting(first, report).pivots.length, 1)
  assert.notEqual(captureHunting(first, { ...report, target_url: 'https://example.com/other' }).id, first.id)
})

test('storage limit refuses extra case, without discarding existing cases', () => {
  const storage = memoryStorage()
  for (let n = 0; n < 5; n++) saveCase(storage, captureHunting(null, { ...report, target_url: 'https://example.com/' + n }))
  const before = storage.getItem(CASE_KEY)
  assert.throws(() => saveCase(storage, captureHunting(null, report)), /Five investigations/)
  assert.equal(storage.getItem(CASE_KEY), before)
})
