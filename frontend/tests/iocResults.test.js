import test from 'node:test'
import assert from 'node:assert/strict'
import { iocScriptMap, filterIndicators, iocExportRows } from '../src/utils/iocResults.js'

const scan = { status: 'ok', indicators: [] }
const scripts = iocScriptMap([
  { sha256: 'abc', index: 1, url: 'https://example.test/a.js', ioc: scan },
  { sha256: 'abc', index: 2, url: 'https://example.test/alias.js', ioc: scan },
  { sha256: 'def', index: 3, url: 'https://example.test/b.js', ioc: { status: 'partial', indicators: [] } },
  { sha256: null, index: 4 }
])
const indicators = [
  { type: 'url', value: 'hxxps://example[.]org/api', host: 'example[.]org', address_scope: 'unresolved',
    scheme: 'https', redacted: true, script_count: 1, occurrences: 2,
    evidence: [{ sha256: 'abc', first_line: 4, occurrences: 2, contexts: ['url_reference'], scan_status: 'ok', redacted: true }] },
  { type: 'ipv4', value: '192[.]168[.]1[.]1', address_scope: 'non_public', redacted: false, script_count: 1, occurrences: 1,
    evidence: [{ sha256: 'def', first_line: 1, occurrences: 1, contexts: ['quoted_host'], scan_status: 'partial', redacted: false }] }
]

test('unique script map retains aliases and excludes uncollected content', () => {
  assert.equal(scripts.size, 2)
  assert.equal(scripts.get('abc').references.length, 2)
})

test('filter searches defanged values, ordinary text, aliases and hash evidence', () => {
  assert.equal(filterIndicators(indicators, scripts, { search: 'https://example.org' }).length, 1)
  assert.equal(filterIndicators(indicators, scripts, { search: 'alias.js' })[0].type, 'url')
  assert.equal(filterIndicators(indicators, scripts, { search: '192.168.1.1', scope: 'non_public' })[0].type, 'ipv4')
  assert.equal(filterIndicators(indicators, scripts, { redacted: 'yes' }).length, 1)
  assert.equal(filterIndicators(indicators, scripts, { type: 'sha256' }).length, 0)
})

test('CSV preserves per-script evidence, redaction and incomplete coverage', () => {
  const [header, ...rows] = iocExportRows({ schema_version: 1, status: 'partial', indicators }, scripts)
  assert.equal(rows.length, 2)
  assert.ok(rows.every(row => row.length === header.length))
  assert.equal(rows[0][header.indexOf('script_references')].length, 2)
  assert.equal(rows[0][header.indexOf('defanged_value')], 'hxxps://example[.]org/api')
  assert.equal(rows[0][header.indexOf('redacted')], true)
  assert.equal(rows[1][header.indexOf('script_scan_status')], 'partial')
})
