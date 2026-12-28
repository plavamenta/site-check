// Stable feature columns shared by the AST table and dataset export.
export const AST_METRICS = ['nodes', 'named_nodes', 'max_depth', 'functions', 'calls',
  'constructors', 'strings', 'identifiers', 'assignments', 'loops', 'branches', 'imports',
  'error_nodes', 'missing_nodes']
export const AST_PATTERNS = ['eval', 'function_constructor', 'string_timeout', 'string_interval',
  'atob', 'from_char_code', 'from_code_point', 'decode_uri_component', 'unescape', 'fetch',
  'xhr', 'websocket', 'event_source', 'send_beacon', 'dynamic_import', 'document_write',
  'document_writeln', 'insert_adjacent_html', 'inner_html', 'outer_html', 'document_cookie',
  'local_storage', 'session_storage']

export function uniqueASTScripts(scripts = []) {
  const byHash = new Map()
  for (const script of scripts) {
    if (!script.sha256 || !script.ast) continue
    const existing = byHash.get(script.sha256)
    const reference = { index: script.index, url: script.url, kind: script.kind, occurrences: script.occurrences }
    if (existing) existing.references.push(reference)
    else byHash.set(script.sha256, { ...script, references: [reference] })
  }
  return [...byHash.values()]
}

export function astFeatureRows(scripts) {
  return [
    ['sha256', 'size_bytes', 'script_index', 'script_url', 'parse_status', 'has_parse_errors',
      'limited', ...AST_METRICS, ...AST_PATTERNS.map(id => 'pattern_' + id)],
    ...scripts.map(script => {
      const ast = script.ast
      const counts = new Map(ast.observations.map(obs => [obs.id, obs.occurrences]))
      return [script.sha256, script.size_bytes, script.index, script.url, ast.status,
        ast.has_parse_errors, ast.limited,
        ...AST_METRICS.map(field => ast.metrics?.[field] ?? null),
        ...AST_PATTERNS.map(id => counts.get(id) ?? (ast.status === 'ok' ? 0 : null))]
    })
  ]
}
