// All extracted indicators are candidates, not reputation verdicts.
export const IOC_TYPES = {
  domain: 'Domain', ipv4: 'IPv4', ipv6: 'IPv6', url: 'URL', websocket: 'WebSocket',
  md5: 'MD5-like', sha1: 'SHA-1-like', sha256: 'SHA-256-like'
}
export const IOC_SCOPES = {
  public: 'Public IP', non_public: 'Non-public IP', local: 'Local hostname',
  special_use: 'Special-use hostname', unresolved: 'DNS not resolved'
}
export const IOC_CONTEXTS = {
  url_reference: 'URL reference', url_host: 'URL host', quoted_host: 'Quoted host', hash_label: 'Hash label'
}

export function iocScriptMap(scripts = []) {
  const grouped = new Map()
  for (const script of scripts) {
    if (!script.sha256 || !script.ioc) continue
    const ref = { index: script.index, url: script.url, kind: script.kind, scope: script.scope, occurrences: script.occurrences }
    if (grouped.has(script.sha256)) grouped.get(script.sha256).references.push(ref)
    else grouped.set(script.sha256, { sha256: script.sha256, references: [ref], scan: script.ioc })
  }
  return grouped
}

export function indicatorKey(item) {
  return item.type + ':' + item.value
}

export function filterIndicators(indicators, scripts, { search = '', type = '', scope = '', redacted = '' } = {}) {
  // Accept either defanged text or ordinary text in the search field.
  const normalize = value => String(value ?? '').toLowerCase().replaceAll('[.]', '.').replaceAll('[:]', ':')
    .replaceAll('hxxp', 'http').replaceAll('[//]', '//')
  const needle = normalize(search.trim())
  return indicators.filter(item => (!type || item.type === type) &&
    (!scope || item.address_scope === scope) && (!redacted || item.redacted) &&
    [item.value, item.host, ...item.evidence.flatMap(ev => [ev.sha256,
      ...(scripts.get(ev.sha256)?.references || []).flatMap(ref => [ref.url, ref.index, ref.kind])])]
      .some(value => normalize(value).includes(needle)))
}

export function iocExportRows(summary, scripts) {
  const rows = [['schema_version', 'report_status', 'indicator_type', 'defanged_value', 'address_scope',
    'scheme', 'port', 'redacted', 'script_count', 'total_occurrences', 'sha256', 'script_references',
    'first_line', 'occurrences_in_script', 'contexts', 'script_scan_status', 'redacted_in_script']]
  for (const item of summary.indicators) {
    for (const ev of item.evidence) rows.push([summary.schema_version, summary.status,
      item.type, item.value, item.address_scope, item.scheme, item.port, item.redacted,
      item.script_count, item.occurrences, ev.sha256, scripts.get(ev.sha256)?.references ?? [],
      ev.first_line, ev.occurrences, ev.contexts, ev.scan_status, ev.redacted])
  }
  return rows
}
