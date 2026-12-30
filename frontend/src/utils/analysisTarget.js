// Match backend/services/common/domains.py after URL hostname normalization.
// WHATWG URL also canonicalizes alternate IPv4 spellings before this check.
const DOMAIN_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/

export function parseAnalysisTarget(value) {
  const input = typeof value === 'string' ? value.trim() : ''
  if (!input || input.includes('\\') || Array.from(input).some(char =>
    char.charCodeAt(0) <= 32 || char.charCodeAt(0) === 127)) {
    throw new Error('Please enter a valid domain or HTTP(S) URL.')
  }

  let parsed
  try {
    const hasScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(input)
    parsed = new URL(hasScheme ? input : 'https://' + input)
  } catch {
    throw new Error('Please enter a valid domain or HTTP(S) URL.')
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '')
  if (!['http:', 'https:'].includes(parsed.protocol) ||
      parsed.username || parsed.password) {
    throw new Error('Please enter a valid domain or HTTP(S) URL without credentials.')
  }

  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname) || hostname.startsWith('[')) {
    throw new Error('Enter a domain name, not an IP address.')
  }
  if (!DOMAIN_PATTERN.test(hostname)) {
    throw new Error('Please enter a valid domain name.')
  }

  if (parsed.port) {
    throw new Error('Non-standard ports are not supported.')
  }

  const path = parsed.pathname || '/'
  if (path.length > 2048 || path.startsWith('//') || /%(?![0-9a-fA-F]{2})/.test(path)) {
    throw new Error('Invalid or unsupported URL path.')
  }

  // Keep the scheme and path but never forward query parameters or fragments.
  return {
    hostname, targetURL: parsed.protocol + '//' + hostname + path,
    // Only retain booleans, never potentially sensitive parameter values.
    ...(input.split('#', 1)[0].includes('?') ? { omittedQuery: true } : {}),
    ...(input.includes('#') ? { omittedFragment: true } : {})
  }
}

export function omittedURLNotice({ omittedQuery, omittedFragment } = {}) {
  if (!omittedQuery && !omittedFragment) return ''
  const removed = omittedQuery && omittedFragment ? 'Query parameters and the URL fragment were'
    : omittedQuery ? 'Query parameters were' : 'The URL fragment was'
  return removed + ' removed for privacy and safety. Only the scheme, hostname and path will be analyzed.'
}

export function stripQueryAndFragment(value) {
  const url = value.split(/[?#]/, 1)[0]
  return {
    url,
    omittedQuery: value.split('#', 1)[0].includes('?'),
    omittedFragment: value.includes('#')
  }
}

export function getInitialTargetURL(domain, candidate) {
  if (!domain) return ''
  const hostname = domain.toLowerCase().replace(/\.$/, '')
  try {
    const target = parseAnalysisTarget(candidate)
    if (target.hostname === hostname) return target.targetURL
  } catch {
    // A direct dashboard visit may not have navigation state.
  }
  return 'https://' + hostname + '/'
}

export function isHostname(name) {
  if (typeof name !== 'string') return false
  try {
    const target = parseAnalysisTarget(name)
    return target.hostname === name && target.targetURL === 'https://' + name + '/'
  } catch {
    return false
  }
}


// Only replace an explicitly selected HTTP(S) scheme; leave the rest of the
// input unchanged so normal target validation still applies before any request.
export function switchTargetScheme(value, scheme) {
  if (typeof value !== 'string' || !['http', 'https'].includes(scheme) ||
      !/^https?:\/\//i.test(value.trim())) return value
  return value.trim().replace(/^https?:\/\//i, scheme + '://')
}
