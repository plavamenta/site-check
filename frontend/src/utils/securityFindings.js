const rank = { critical: 0, high: 1, warning: 2, info: 3 }
const headerNotes = {
  'Content-Security-Policy': 'Review the policy for this page and restrict permitted sources.',
  'Strict-Transport-Security': 'Review HTTPS enforcement and configure HSTS where appropriate.',
  'X-Frame-Options': 'Use an appropriate frame-ancestors policy or X-Frame-Options.',
  'X-Content-Type-Options': 'Consider X-Content-Type-Options: nosniff.',
  'Referrer-Policy': 'Review the intended referrer policy.',
  'Permissions-Policy': 'Review which browser features this application requires.'
}
const list = value => Array.isArray(value) ? value : []

export function buildSecurityFindings(result, supplemental = {}) {
  const findings = []
  const add = (panel, severity, title, evidence, recommendation = '') => {
    findings.push({ panel, severity, title, evidence: String(evidence || '—'), recommendation })
  }
  const redirects = result?.https_redirects
  if (redirects?.https_downgrade === true || list(supplemental.cors?.probes).some(p => p.https_downgrade)) {
    add(redirects?.https_downgrade ? 'redirects' : 'cors', 'high', 'HTTPS → HTTP redirect observed',
      'An encrypted entry advertised an unencrypted HTTP destination.',
      'Keep secure navigation on HTTPS.')
  }
  if (redirects?.http_to_https === false && redirects.http?.completed) {
    add('redirects', 'warning', 'HTTP entry did not upgrade to HTTPS',
      'The completed HTTP-entry chain did not reach HTTPS.', 'Redirect plaintext requests to HTTPS.')
  }
  if (redirects?.redirect_loop) add('redirects', 'warning', 'Redirect loop detected', 'The observed chain repeated a destination.')
  if (redirects?.blocked_destination) add('redirects', 'info', 'Redirect destination blocked by Site/Check.', 'The redirect could not be assessed under the destination safety policy.')
  if (redirects?.other_hostname_change) add('redirects', 'info', 'Other hostname redirect observed', 'The redirect chain changed to a different hostname.')
  if (result?.status === 'ok') {
    for (const header of list(result.security_headers)) {
      if (list(header.findings).length) {
        for (const finding of header.findings) {
          add('headers', finding.severity === 'warning' ? 'warning' : 'info',
            finding.title, finding.detail, finding.recommendation || headerNotes[header.name])
        }
      } else if (header.status === 'Missing') {
        const severity = ['Permissions-Policy', 'Referrer-Policy'].includes(header.name) ? 'info' : 'warning'
        add('headers', severity, header.name + ' missing', 'Not observed in the sampled HTTP response.', headerNotes[header.name])
      } else if (header.status === 'Review required') {
        const normalReview = ['Content-Security-Policy', 'Permissions-Policy'].includes(header.name)
        add('headers', normalReview ? 'info' : 'warning', header.name + ' requires review',
          normalReview ? 'A policy is present; its effectiveness has not been established.' : 'The observed header did not meet the basic configuration check.', headerNotes[header.name])
      }
    }
    for (const cookie of list(result.cookie_security?.cookies)) {
      if (cookie.expired || cookie.status === 'Expired / deleted') continue
      for (const finding of list(cookie.findings)) {
        add('cookies', finding.severity === 'warning' ? 'warning' : 'info',
          finding.message, 'Cookie: ' + cookie.name + (cookie.domain ? ' · ' + cookie.domain : ''),
          'Review this cookie attribute in the context of its intended purpose.')
      }
    }
    if (result.cookie_security?.unparsed_count > 0) {
      add('cookies', 'info', 'Some cookies could not be parsed', result.cookie_security.unparsed_count + ' unparsed Set-Cookie fields.')
    }
  }
  const banners = list(result?.response_insights?.information_disclosure?.headers)
  for (const header of new Set(banners.filter(h => h.version_disclosed).map(h => h.header))) {
    add('information', 'info', 'Software version disclosed in ' + header,
      'Version disclosure was observed' + (result?.status !== 'ok' ? ' in a partial response.' : '.'),
      'Review whether detailed version banners are necessary; disclosure alone is not a vulnerability.')
  }
  for (const finding of list(supplemental.cors?.findings)) {
    if (finding.code === 'https_downgrade') continue
    add('cors', finding.severity === 'warning' ? 'warning' : 'info', finding.title, finding.detail)
  }
  for (const version of list(supplemental.tls?.versions)) {
    if (version.status === 'supported' && ['TLS 1.0', 'TLS 1.1'].includes(version.version)) {
      add('tls', 'high', version.version + ' accepted', 'Verified handshake at ' + supplemental.tls.connected_ip + ' · ' + version.cipher,
        'Disable deprecated TLS versions; support TLS 1.2 and preferably TLS 1.3.')
    }
  }
  for (const doc of list(supplemental.documents?.documents)) {
    if (doc.document === 'security.txt' && doc.status === 'present') {
      if (['expired', 'invalid', 'missing'].includes(doc.details?.expiry_status) || !doc.details?.contacts?.length) {
        add('documents', 'info', 'security.txt needs maintenance',
          'Contact or expiry information is missing, expired or invalid.', 'Review RFC 9116 contact and expiry fields.')
      }
    }
  }
  const unique = new Map(findings.map(row => [JSON.stringify(row), row]))
  return [...unique.values()].sort((a, b) =>
    rank[a.severity] - rank[b.severity] || a.title.localeCompare(b.title) || a.evidence.localeCompare(b.evidence))
}

export function securityCoverage(result, supplemental = {}) {
  return [
    { name: 'Headers & cookies', panel: 'headers', status: !result ? 'Not checked' : result.status === 'ok' ? 'Observed' : 'Incomplete' },
    { name: 'Redirects', panel: 'redirects', status: !result?.https_redirects ? 'Not checked' : result.https_redirects.https?.completed && result.https_redirects.http?.completed ? 'Observed' : 'Incomplete' },
    { name: 'Cache & cross-origin policies', panel: 'policies', status: !result ? 'Not checked' : !result.response_policies ? 'Unavailable' : result.status === 'ok' ? 'Observed' : 'Partial response' },
    { name: 'Response insights', panel: 'information', status: result?.response_insights ? (result.status === 'ok' ? 'Observed' : 'Partial response') : 'Not checked' },
    { name: 'OPTIONS / preflight', panel: 'cors', status: !supplemental.preflight ? 'Not checked' : supplemental.preflight.status === 'ok' ? 'Observed' : 'Incomplete' },
    { name: 'CORS', panel: 'cors', status: !supplemental.cors ? 'Not checked' : supplemental.cors.status === 'ok' ? 'Observed' : 'Incomplete' },
    { name: 'HSTS preload', panel: 'protocols', status: !supplemental.preload ? 'Not checked' : ['preloaded', 'pending', 'unknown', 'removed', 'pending-removal'].includes(supplemental.preload.status) ? 'Observed' : 'Incomplete' },
    { name: 'Public web documents', panel: 'documents', status: !supplemental.documents ? 'Not checked' : supplemental.documents.status === 'ok' && list(supplemental.documents.documents).length > 0 && list(supplemental.documents.documents).every(d => ['present', 'missing'].includes(d.status)) ? 'Observed' : 'Incomplete' },
    { name: 'TLS capabilities', panel: 'tls', status: !supplemental.tls ? 'Not checked' : supplemental.tls.status === 'ok' ? 'Observed' : 'Incomplete' }
  ]
}

// Zero findings only has meaning after at least one actual observation.
// Partial results with evidence remain exportable; a failed attempt alone does not.
export function securityOverviewState(result, supplemental = {}) {
  const findings = buildSecurityFindings(result, supplemental)
  const coverage = securityCoverage(result, supplemental)
  const attempted = Boolean(result || Object.values(supplemental).some(Boolean))
  const observed = coverage.some(item => ['Observed', 'Partial response'].includes(item.status)) ||
    list(supplemental.cors?.probes).some(probe => probe.status === 'ok') ||
    list(supplemental.preflight?.probes).some(probe => probe.status === 'ok') ||
    list(supplemental.tls?.versions).some(version => ['supported', 'rejected'].includes(version.status)) ||
    list(supplemental.documents?.documents).some(doc => ['present', 'missing'].includes(doc.status)) ||
    ['http', 'https'].some(kind => list(result?.https_redirects?.[kind]?.chain)
      .some(hop => Number.isInteger(hop.status)))
  const available = Boolean(observed || findings.length)
  const counts = Object.fromEntries(Object.keys(rank).map(level => [
    level, available ? findings.filter(finding => finding.severity === level).length : null
  ]))
  return { findings, coverage, attempted, available, counts }
}
