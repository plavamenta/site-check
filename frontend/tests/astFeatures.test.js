import test from 'node:test'
import assert from 'node:assert/strict'
import { astFeatureRows, uniqueASTScripts, AST_METRICS, AST_PATTERNS } from '../src/utils/astFeatures.js'

test('AST dataset groups identical content but keeps reference identity', () => {
  const ast = { status: 'ok', metrics: { nodes: 12 }, observations: [{ id: 'fetch', occurrences: 2 }] }
  const scripts = uniqueASTScripts([
    { sha256: 'a', index: 1, ast, kind: 'inline', occurrences: 1 },
    { sha256: 'a', index: 2, ast, url: 'https://example.test/script.js', occurrences: 2 },
    { sha256: null, index: 3, ast: null }
  ])
  assert.equal(scripts.length, 1)
  assert.equal(scripts[0].references.length, 2)
  assert.equal(scripts[0].references[1].occurrences, 2)
  const [header, row] = astFeatureRows(scripts)
  assert.equal(header.length, row.length)
  assert.equal(header.length, 7 + AST_METRICS.length + AST_PATTERNS.length)
  assert.equal(row[header.indexOf('nodes')], 12)
  assert.equal(row[header.indexOf('pattern_fetch')], 2)
  assert.equal(row[header.indexOf('pattern_eval')], 0)
})

test('incomplete parsing does not export missing pattern counts as zeros', () => {
  const ast = { status: 'partial', metrics: { nodes: 8 }, observations: [{ id: 'fetch', occurrences: 1 }] }
  const [header, row, unavailable] = astFeatureRows([
    { sha256: 'a', ast }, { sha256: 'b', ast: { status: 'unavailable', metrics: null, observations: [] } }
  ])
  assert.equal(row[header.indexOf('pattern_fetch')], 1)
  assert.equal(row[header.indexOf('pattern_eval')], null)
  assert.equal(unavailable[header.indexOf('nodes')], null)
  assert.equal(unavailable[header.indexOf('pattern_eval')], null)
})
