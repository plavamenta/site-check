// Fixed feature schema; indicators are not malware labels.
export const OBFUSCATION_METRICS = [
  ['source_bytes', 'Source bytes'], ['source_entropy', 'Source entropy'],
  ['max_line_bytes', 'Longest line (bytes)'], ['long_lines', 'Long lines'],
  ['quoted_strings', 'Quoted strings'], ['max_string_bytes', 'Longest literal (bytes)'],
  ['max_literal_entropy', 'Max literal entropy'], ['long_strings', 'Long literals'],
  ['high_entropy_strings', 'High-entropy literals'], ['base64_like_strings', 'Base64-like literals'],
  ['hex_like_strings', 'Hex-like literals'], ['hex_escapes', 'Hex escapes'],
  ['unicode_escapes', 'Unicode escapes'], ['identifier_occurrences', 'Identifier occurrences'],
  ['short_identifiers', 'Short identifiers'], ['short_identifier_ratio', 'Short identifier ratio'],
  ['computed_property_accesses', 'Computed property accesses'], ['literal_concat_expressions', 'Literal concatenations'],
  ['dynamic_code_calls', 'Dynamic-code patterns'], ['decoding_calls', 'Decoding patterns']
]

export const OBFUSCATION_INDICATORS = [
  'long_line', 'long_string', 'high_entropy_string', 'base64_like', 'hex_like',
  'escape_density', 'short_identifier_density', 'dynamic_and_decoding'
]

export function uniqueObfuscationScripts(scripts = []) {
  const grouped = new Map()
  for (const script of scripts) {
    if (!script.sha256 || !script.obfuscation) continue
    const ref = { index: script.index, url: script.url, kind: script.kind, occurrences: script.occurrences }
    if (grouped.has(script.sha256)) grouped.get(script.sha256).references.push(ref)
    else grouped.set(script.sha256, {
      sha256: script.sha256, size_bytes: script.size_bytes, index: script.index,
      url: script.url, references: [ref], obfuscation: script.obfuscation
    })
  }
  return [...grouped.values()]
}

export function obfuscationFeatureRows(scripts) {
  return [
    ['schema_version', 'sha256', 'size_bytes', 'script_index', 'script_url', 'analysis_status',
      ...OBFUSCATION_METRICS.map(([key]) => key),
      ...OBFUSCATION_INDICATORS.map(key => 'indicator_' + key)],
    ...scripts.map(script => {
      const scan = script.obfuscation
      const counts = new Map(scan.indicators.map(indicator => [indicator.id, indicator.occurrences]))
      return [scan.schema_version, script.sha256, script.size_bytes, script.index, script.url, scan.status,
        ...OBFUSCATION_METRICS.map(([key]) => scan.metrics?.[key] ?? null),
        ...OBFUSCATION_INDICATORS.map(key => counts.get(key) ?? (scan.status === 'ok' ? 0 : null))]
    })
  ]
}
