import test from 'node:test'
import assert from 'node:assert/strict'
import { filterFindingGroups, threatFindingEvidence, threatFindingRows } from '../src/utils/threatFindings.js'

const coverage = { local_network: 'ok', ast: 'ok', obfuscation: 'ok', yara: 'ok' }
const local = { id: 'network:1', source: 'local_network', rule_id: 'local_network_reference',
  title: 'Local network reference', review_priority: 'informational', confidence: 'unspecified',
  classification: 'observation', source_status: 'ok', first_line: 2, occurrences: 1,
  local_reference: { host: 'localhost', scheme: 'http', port: 8080 } }
const yara = { id: 'yara:local:rule', source: 'yara', rule_id: 'local:rule', title: 'Rule A',
  review_priority: 'medium', confidence: 'low', classification: 'heuristic', source_status: 'ok',
  matched_patterns: 2, first_sampled_offset: 0 }
const groups = [
  { sha256: 'one', size_bytes: 12, references: [{ index: 1, url: 'https://example.test/a.js' }, { index: 2, url: 'https://example.test/alias.js' }],
    coverage_status: 'ok', coverage, findings: [local, yara], has_rule_matches: true, yara_ruleset_sha256: 'rules' },
  { sha256: 'two', size_bytes: 10, references: [{ index: 3, url: 'https://example.test/b.js' }],
    coverage_status: 'partial', coverage: { ...coverage, yara: 'unavailable' }, findings: [], has_rule_matches: false },
  { sha256: 'three', size_bytes: 11, references: [{ index: 4, url: null }],
    coverage_status: 'ok', coverage, findings: [], has_rule_matches: false },
  { sha256: 'four', size_bytes: 11, references: [{ index: 5, url: null }],
    coverage_status: 'ok', coverage, findings: [local], has_rule_matches: false }
]

test('filters by script alias, evidence source, rule, priority and host without mutating data', () => {
  assert.equal(filterFindingGroups(groups, { search: 'alias.js' })[0].matchingFindings.length, 2)
  assert.equal(filterFindingGroups(groups, { search: 'local:rule' })[0].matchingFindings.length, 1)
  assert.equal(filterFindingGroups(groups, { search: 'localhost', source: 'local_network' }).length, 2)
  assert.equal(filterFindingGroups(groups, { priority: 'medium' })[0].matchingFindings[0].source, 'yara')
  assert.equal(filterFindingGroups(groups, { source: 'yara', priority: 'informational' }).length, 0)
  assert.equal(groups[0].findings.length, 2)
})

test('incomplete no-observation groups never masquerade as completed negative results', () => {
  assert.deepEqual(filterFindingGroups(groups, { view: 'without' }).map(g => g.sha256), ['three'])
  assert.deepEqual(filterFindingGroups(groups, { view: 'incomplete' }).map(g => g.sha256), ['two'])
  assert.deepEqual(filterFindingGroups(groups, { view: 'matches' }).map(g => g.sha256), ['one'])
  assert.deepEqual(filterFindingGroups(groups, { view: 'observations' }).map(g => g.sha256), ['four'])
})

test('source evidence preserves first offset zero and local reference identity', () => {
  assert.match(threatFindingEvidence(yara), /offset 0/)
  assert.match(threatFindingEvidence(local), /localhost/)
  assert.match(threatFindingEvidence(local), /port 8080/)
})

test('CSV includes all aliases and incomplete/no-observation coverage without inventing counts', () => {
  const [header, ...rows] = threatFindingRows({ schema_version: 1, scripts: groups })
  assert.equal(rows.length, 5)
  assert.ok(rows.every(row => row.length === header.length))
  assert.equal(rows[0][header.indexOf('script_references')].length, 2)
  assert.equal(rows[1][header.indexOf('first_sampled_offset')], 0)
  assert.equal(rows[2][header.indexOf('coverage_yara')], 'unavailable')
  assert.equal(rows[2][header.indexOf('occurrences')], null)
  assert.equal(rows[1][header.indexOf('yara_ruleset_sha256')], 'rules')
})
