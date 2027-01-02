import { isSupersededEvidence } from './collectedEvidence.js'

const list = value => Array.isArray(value) ? value : []

// Compare only recorded URLs, not script execution, redirects of resources,
// nonce/hash content, or browser behavior.
export function collectedClientPage(snapshot, target, finalURL) {
  const rows = snapshot.results.filter(row => !isSupersededEvidence(row) && row.tab === 'client-side' && row.base_key !== 'client-side:resource-intelligence' && row.target === target)
  if (!rows.length) return null
  const last = Math.max(...rows.map(row => row.observation))
  const latest = rows.filter(row => row.observation === last)
  const html = latest.find(row => row.base_key === 'client-side:html')
  if (!html || !['ok', 'partial'].includes(html.provider_status) || html.data?.page_url !== finalURL) return null
  const report = Object.assign({}, ...latest.map(row => row.data))
  return { ...report, checkedAt: html.checked_at, partial: html.provider_status === 'partial' || report.truncated }
}

export function clientResources(report) {
  const result = new Map()
  const add = (directive, value, kind) => {
    if (!directive || typeof value !== 'string' || value.includes('…')) return
    try {
      const url = new URL(value.replace(/^(wss?)\[:\]/i, '$1:').replaceAll('[.]', '.'))
      if (!['http:', 'https:', 'ws:', 'wss:'].includes(url.protocol) || url.username || url.password) return
      url.search = ''; url.hash = ''
      result.set(directive + ':' + url.href, { directive, url: url.href, kind })
    } catch { /* Unsupported or incomplete reference */ }
  }
  for (const item of list(report.scripts)) if (item.kind === 'external' && (!item.script_type || ['classic', 'module'].includes(item.script_type)))
    add('script-src-elem', item.url, 'Script')
  for (const item of [...list(report.dependencies), ...list(report.mixed_content)]) {
    const directive = { script: 'script-src-elem', img: 'img-src', image: 'img-src', audio: 'media-src', video: 'media-src', object: 'object-src', embed: 'object-src', iframe: 'frame-src' }[item.tag]
      || (item.tag === 'link' && ['declared', 'not_declared'].includes(item.integrity) ? 'style-src-elem' : null)
    add(directive, item.url, item.tag)
  }
  for (const item of list(report.iframes)) if (item.kind === 'url') add('frame-src', item.url, 'Frame')
  for (const item of list(report.forms)) add('form-action', item.action, 'Form action')
  for (const item of list(report.websockets)) add('connect-src', item.value, 'WebSocket reference')
  return [...result.values()].slice(0, 400)
}

function compareSource(source, resource, page) {
  if (typeof source !== 'string') return 'unknown'
  const value = source.toLowerCase()
  if (value === "'none'") return 'no match'
  if (value === "'self'") {
    if (resource.origin === page.origin) return 'match'
    // Browser scheme-upgrades and WebSocket self handling vary.
    if (resource.hostname === page.hostname) return 'unknown'
    return 'no match'
  }
  if (value === '*') return ['http:', 'https:'].includes(resource.protocol) ? 'match' : 'unknown'
  if (value.startsWith("'")) return ['unsafe-inline', 'unsafe-eval', 'report-sample', 'wasm-unsafe-eval'].some(s => value === "'" + s + "'") ? 'no match' : 'unknown'
  if (/^[a-z][a-z\d+.-]*:$/.test(value)) {
    if (value === resource.protocol) return 'match'
    if (value === 'http:' && resource.protocol === 'https:' || value === 'ws:' && resource.protocol === 'wss:') return 'unknown'
    return 'no match'
  }
  // Path-specific CSP expressions, port wildcards and unrecognized syntax
  // cannot be evaluated confidently from redacted static references.
  const host = value.match(/^(?:(https?|wss?):\/\/)?(\*\.)?([a-z0-9.-]+)(?::(\d+))?\/?$/)
  if (!host) return 'unknown'
  const wanted = host[3]
  if (host[2] ? !resource.hostname.endsWith('.' + wanted) : resource.hostname !== wanted) return 'no match'
  const protocol = host[1] ? host[1] + ':' : page.protocol
  if (resource.protocol !== protocol) return 'unknown'
  const defaultPort = ['https:', 'wss:'].includes(protocol) ? '443' : '80'
  return (resource.port || defaultPort) === (host[4] || defaultPort) ? 'match' : 'no match'
}

export function comparePolicy(group, resource, pageURL) {
  if (!group?.header_present) return 'No policy'
  let url, page
  try { url = new URL(resource.url); page = new URL(pageURL) } catch { return 'Indeterminate' }
  const policies = list(group.policies)
  if (!policies.length) return 'Indeterminate'
  const outcomes = policies.map(policy => {
    const directive = list(policy?.directives).find(row => row?.directive === resource.directive)
    if (!directive) return 'unknown'
    if (directive.state === 'not_restricted') return 'unrestricted'
    if (directive.state === 'deny_all') return 'no match'
    const sources = list(directive.sources)
    if (!sources.length) return 'unknown'
    if (resource.directive.startsWith('script-') && sources.some(s => /nonce|hash|strict-dynamic/i.test(s))) return 'unknown'
    const matches = sources.map(source => compareSource(source, url, page))
    if (matches.includes('match')) return 'match'
    if (directive.sources_truncated || matches.includes('unknown')) return 'unknown'
    return 'no match'
  })
  if (outcomes.includes('no match')) return 'No source match'
  if (group.truncated || outcomes.includes('unknown')) return 'Indeterminate'
  if (outcomes.every(outcome => outcome === 'unrestricted')) return 'Not restricted'
  return 'Source match'
}

export function correlateCSP(server, client) {
  if (!server || server.status !== 'ok' || !client || server.url !== client.page_url ||
    server.http_status !== client.http_status) return null
  const csp = list(server.security_headers).find(header => header.name === 'Content-Security-Policy')
  if (!csp) return null
  const groups = list(csp.policies)
  if (!groups.length && csp.status !== 'Missing') return null
  return clientResources(client).map(resource => ({
    ...resource,
    enforced: comparePolicy(groups.find(g => g.mode === 'enforce'), resource, client.page_url),
    reportOnly: comparePolicy(groups.find(g => g.mode === 'report_only'), resource, client.page_url)
  }))
}

export function collectedServerPage(snapshot, target, finalURL) {
  const latest = snapshot.results.filter(row => !isSupersededEvidence(row) && row.base_key === 'server-side:headers' && row.target === target)
    .sort((a, b) => b.observation - a.observation)[0]
  if (!latest || latest.provider_status !== 'ok' || latest.data?.url !== finalURL ||
      !Array.isArray(latest.data?.security_headers)) return null
  return { ...latest.data, status: 'ok', checked_at: latest.checked_at }
}
