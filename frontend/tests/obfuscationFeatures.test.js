import test from 'node:test'
import assert from 'node:assert/strict'
import { OBFUSCATION_METRICS, OBFUSCATION_INDICATORS, uniqueObfuscationScripts, obfuscationFeatureRows } from '../src/utils/obfuscationFeatures.js'

test('feature export deduplicates script content and retains source aliases without raw code', () => {
  const obfuscation = { schema_version: 1, status: 'ok', metrics: { source_entropy: 3.5 }, indicators: [{ id: 'long_line', occurrences: 1 }] }
  const rows = uniqueObfuscationScripts([
    { sha256: 'a', index: 1, obfuscation, body: 'do not export', occurrences: 1 },
    { sha256: 'a', index: 2, url: 'https://example.test/s.js', obfuscation, occurrences: 2 },
    { sha256: null, index: 3 }
  ])
  assert.equal(rows.length, 1)
  assert.equal(rows[0].references[1].occurrences, 2)
  assert.equal(Object.hasOwn(rows[0], 'body'), false)
  const [header, row] = obfuscationFeatureRows(rows)
  assert.equal(header.length, 6 + OBFUSCATION_METRICS.length + OBFUSCATION_INDICATORS.length)
  assert.equal(row.length, header.length)
  assert.equal(row[header.indexOf('source_entropy')], 3.5)
  assert.equal(row[header.indexOf('indicator_long_line')], 1)
  assert.equal(row[header.indexOf('indicator_hex_like')], 0)
})

test('incomplete feature vectors do not turn unknown values into zeros', () => {
  const [header, row, unavailable] = obfuscationFeatureRows([
    { obfuscation: { schema_version: 1, status: 'partial', metrics: { source_entropy: 3 }, indicators: [{ id: 'long_line', occurrences: 1 }] } },
    { obfuscation: { schema_version: 1, status: 'unavailable', metrics: null, indicators: [] } }
  ])
  assert.equal(row[header.indexOf('indicator_long_line')], 1)
  assert.equal(row[header.indexOf('indicator_hex_like')], null)
  assert.equal(unavailable[header.indexOf('source_entropy')], null)
  assert.equal(unavailable[header.indexOf('indicator_long_line')], null)
})
