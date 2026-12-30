// Evidence-level coverage shared by live workspaces and report projections.
// A single HTTP response may complete several separately counted sections.
const FAILED = new Set(['unavailable', 'blocked', 'rate_limited', 'error'])
const CLIENT_FIELDS = {
  html: [['scripts'], ['event_handlers']],
  dependencies: [['dependencies'], ['libraries', 'library_hints']],
  resources: [['external_hosts'], ['mixed_content']],
  forms: [['forms']],
  iframes: [['iframes']],
  websockets: [['websockets', 'websocket_references']],
  tracking: [['tracking', 'tracking_services']],
  redirects: [['meta_refresh']]
}

export function webSectionStatus(tab, id, raw) {
  if (!raw) return null
  const api = raw.api?.status || raw.status
  if (tab === 'client-side') {
    if (FAILED.has(api)) return api
    if (id === 'resource-intelligence') {
      if (!raw.summary || !Array.isArray(raw.scripts) || !Array.isArray(raw.external_resources) || !Array.isArray(raw.service_workers)) return 'unavailable'
      return ['ok', 'partial', 'no_data'].includes(api) ? api : 'unavailable'
    }
    const fields = CLIENT_FIELDS[id]
    if (!fields) return api
    const arrays = fields.map(aliases => aliases.map(key => raw[key]).find(Array.isArray))
    if (!raw.summary || !arrays.every(Array.isArray)) {
      return raw.summary && arrays.some(Array.isArray) ? 'partial' : 'unavailable'
    }
    if (api === 'partial' || raw.truncated) return 'partial'
    if (api !== 'ok' && api !== 'no_data') return 'unavailable'
    return arrays.every(rows => rows.length === 0) ? 'no_data' : 'ok'
  }

  if (tab !== 'server-side' || !['headers', 'redirects', 'policies', 'information'].includes(id)) return api
  if (id === 'redirects' && raw.https_redirects) {
    // The redirect chains have their own coverage independent of page access.
    const { http, https } = raw.https_redirects
    return http?.completed && https?.completed ? 'ok' : 'partial'
  }
  const present = id === 'headers' ? Array.isArray(raw.security_headers) && !!raw.cookie_security
    : id === 'policies' ? !!raw.response_policies : id === 'information' ? !!raw.response_insights : false
  if (!present) {
    if (FAILED.has(api)) return api
    if (id === 'headers' && (Array.isArray(raw.security_headers) || raw.cookie_security)) return 'partial'
    return 'unavailable'
  }
  // A refusal or incomplete chain is not a normal successful page observation.
  if (FAILED.has(api) || api === 'partial' || raw.status === 'partial') return 'partial'
  return api === 'ok' ? 'ok' : 'unavailable'
}
