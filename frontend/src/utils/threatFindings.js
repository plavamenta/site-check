// The review queue contains observations, not independent malware detections.
export const FINDING_SOURCES = {
  local_network: { label: 'Local network', panel: 'local-network-references' },
  ast: { label: 'AST', panel: 'javascript-ast-analysis' },
  obfuscation: { label: 'Obfuscation', panel: 'obfuscation-analysis' },
  yara: { label: 'YARA', panel: 'yara-detection' }
}
export const REVIEW_PRIORITIES = ['high', 'medium', 'low', 'informational', 'unspecified']

function includes(needle, values) {
  return values.some(value => String(value ?? '').toLowerCase().includes(needle))
}

// Filter at both levels: matching a script alias shows its evidence, while
// matching just a rule/host shows only that evidence. Never mutate exports.
export function filterFindingGroups(groups, { search = '', source = '', priority = '', view = 'evidence' } = {}) {
  const needle = search.trim().toLowerCase()
  return groups.flatMap(group => {
    const hasEvidence = group.findings.length > 0
    if (view === 'evidence' && !hasEvidence) return []
    if (view === 'matches' && !group.has_rule_matches) return []
    if (view === 'observations' && (!hasEvidence || group.has_rule_matches)) return []
    if (view === 'incomplete' && group.coverage_status === 'ok') return []
    if (view === 'without' && (hasEvidence || group.coverage_status !== 'ok')) return []
    const scriptMatch = !needle || includes(needle, [group.sha256,
      ...group.references.flatMap(ref => [ref.url, ref.index, ref.kind, ref.scope])])
    const matchingFindings = group.findings.filter(finding =>
      (!source || finding.source === source) && (!priority || finding.review_priority === priority) &&
      (scriptMatch || includes(needle, [finding.rule_id, finding.title, finding.category,
        finding.description, finding.local_reference?.host])))
    if ((source || priority || !scriptMatch) && !matchingFindings.length) return []
    return [{ ...group, matchingFindings }]
  })
}

export function threatFindingEvidence(finding) {
  if (finding.source === 'yara') {
    return finding.matched_patterns + ' matched pattern(s)' +
      (finding.first_sampled_offset == null ? ' · no sampled offset' : ' · first sampled byte offset ' + finding.first_sampled_offset)
  }
  const ref = finding.local_reference
  const target = ref ? [ref.host, ref.scheme?.toUpperCase(), ref.port == null ? null : 'port ' + ref.port].filter(Boolean).join(' · ') + ' · ' : ''
  const line = finding.first_line == null ? '' : 'Line ' + finding.first_line + ' · '
  return target + line + (finding.occurrences == null ? 'Occurrence count unavailable' : finding.occurrences + ' occurrence(s)')
}

export function threatFindingRows(summary) {
  const coverageKeys = Object.keys(FINDING_SOURCES)
  const rows = [['schema_version', 'sha256', 'script_references', 'size_bytes', 'coverage_status', 'yara_ruleset_sha256',
    ...coverageKeys.map(source => 'coverage_' + source),
    'source', 'rule_id', 'title', 'classification', 'review_priority', 'confidence',
    'source_status', 'description', 'first_line', 'occurrences', 'local_host', 'local_scheme',
    'local_port', 'matched_patterns', 'first_sampled_offset', 'rule_category', 'rule_author',
    'rule_reference', 'rule_license', 'rule_license_url', 'rule_version']]
  for (const group of summary.scripts) {
    const base = [summary.schema_version, group.sha256, group.references, group.size_bytes,
      group.coverage_status, group.yara_ruleset_sha256 ?? null, ...coverageKeys.map(source => group.coverage[source])]
    if (!group.findings.length) {
      rows.push([...base, null, null,
        group.coverage_status === 'ok' ? 'No observations in completed checks' : 'Incomplete coverage; no recorded observations',
        null, null, null, null, null, null, null, null, null, null, null, null,
        null, null, null, null, null, null])
      continue
    }
    for (const item of group.findings) rows.push([...base, item.source, item.rule_id, item.title,
      item.classification, item.review_priority, item.confidence, item.source_status, item.description,
      item.first_line, item.occurrences, item.local_reference?.host ?? null, item.local_reference?.scheme ?? null,
      item.local_reference?.port ?? null, item.matched_patterns, item.first_sampled_offset,
      item.rule_category ?? null, item.rule_author ?? null, item.rule_reference ?? null,
      item.rule_license ?? null, item.rule_license_url ?? null, item.rule_version ?? null])
  }
  return rows
}
