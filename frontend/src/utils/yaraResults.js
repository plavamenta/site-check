// Preserve one scan per content hash, with all source aliases.
export function uniqueYARAScripts(scripts = []) {
  const grouped = new Map()
  for (const script of scripts) {
    if (!script.sha256 || !script.yara) continue
    const reference = { index: script.index, url: script.url, kind: script.kind, occurrences: script.occurrences }
    if (grouped.has(script.sha256)) grouped.get(script.sha256).references.push(reference)
    else grouped.set(script.sha256, { sha256: script.sha256, size_bytes: script.size_bytes,
      index: script.index, url: script.url, references: [reference], yara: script.yara })
  }
  return [...grouped.values()]
}

// Include an explicit scan status row for no-match and unavailable content.
// Do not conflate unavailable scans with negative results.
export function yaraExportRows(scripts, ruleset) {
  const header = ['sha256', 'size_bytes', 'script_index', 'script_url', 'scan_status',
    'engine_version', 'ruleset_sha256', 'namespace', 'rule', 'classification', 'priority',
    'confidence', 'description', 'pattern', 'occurrences', 'offset_samples', 'evidence_limited',
    'category', 'author', 'reference', 'license', 'license_url', 'version']
  const rows = scripts.flatMap(script => {
    const scan = script.yara
    const base = [script.sha256, script.size_bytes, script.index, script.url, scan.status,
      ruleset?.engine_version ?? null, scan.ruleset_sha256]
    if (!scan.matches.length) return [[...base, null, null, null, null, null, scan.reason,
      null, scan.status === 'ok' ? 0 : null, null, scan.evidence_limited, null, null, null, null, null, null]]
    return scan.matches.flatMap(match => {
      const metadata = [match.namespace, match.rule, match.classification, match.priority, match.confidence, match.description]
      return (match.evidence.length ? match.evidence : [null]).map(pattern => [
        ...base, ...metadata, pattern?.pattern ?? null, pattern?.occurrences ?? null,
        pattern?.samples?.map(sample => sample.offset + ':' + sample.length).join(' ') ?? null,
        scan.evidence_limited, match.category ?? null, match.author ?? null, match.reference ?? null,
        match.license ?? null, match.license_url ?? null, match.version ?? null
      ])
    })
  })
  return [header, ...rows]
}
