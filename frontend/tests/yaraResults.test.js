import test from 'node:test'
import assert from 'node:assert/strict'
import { uniqueYARAScripts, yaraExportRows } from '../src/utils/yaraResults.js'

test('YARA export groups by unique hash and preserves aliases', () => {
  const match = { namespace: 'local', rule: 'fixture', classification: 'heuristic',
    priority: 'medium', confidence: 'low', description: 'fixture', author: 'Rule author', category: 'loader', reference: 'https://example.test/rule', license: 'Example license', license_url: 'https://example.test/license', version: '2.0', evidence: [
      { pattern: '$first', occurrences: 2, samples: [{ offset: 1, length: 5 }] }
    ]}
  const yara = { status: 'ok', ruleset_sha256: 'rules', matches: [match], evidence_limited: false }
  const scripts = uniqueYARAScripts([
    { sha256: 'a', index: 1, yara, body: 'do not export' },
    { sha256: 'a', index: 2, yara, url: 'https://example.test/js', occurrences: 2 },
    { sha256: null, index: 3 }
  ])
  assert.equal(scripts.length, 1)
  assert.equal(scripts[0].references.length, 2)
  assert.equal(Object.hasOwn(scripts[0], 'body'), false)
  const [header, row] = yaraExportRows(scripts, { engine_version: '1' })
  assert.equal(header.length, row.length)
  assert.equal(row[header.indexOf('rule')], 'fixture')
  assert.equal(row[header.indexOf('offset_samples')], '1:5')
  assert.equal(row[header.indexOf('author')], 'Rule author')
  assert.equal(row[header.indexOf('license_url')], 'https://example.test/license')
  assert.equal(row[header.indexOf('category')], 'loader')
})

test('unavailable scans export unknown counts, not zero matches', () => {
  const [header, noMatch, unavailable] = yaraExportRows([
    { yara: { status: 'ok', matches: [], evidence_limited: false } },
    { yara: { status: 'unavailable', matches: [], reason: 'timeout', evidence_limited: false } }
  ], null)
  assert.equal(noMatch.length, header.length)
  assert.equal(unavailable.length, header.length)
  assert.equal(noMatch[header.indexOf('occurrences')], 0)
  assert.equal(unavailable[header.indexOf('occurrences')], null)
  assert.equal(unavailable[header.indexOf('description')], 'timeout')
})
