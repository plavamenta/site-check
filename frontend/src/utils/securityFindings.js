import { CHECKS, STATUS_LABELS, reportStatus } from './analysisStatus.js'
import { webSectionStatus } from './webSectionStatus.js'
import { explainFinding } from './findingExplanations.js'

const rank = { critical: 0, high: 1, warning: 2, info: 3 }
const headerNotes = {
  'Content-Security-Policy': 'Review the policy for this page and restrict permitted sources.',
  'Strict-Transport-Security': 'Review HTTPS enforcement and configure HSTS where appropriate.',
  'X-Frame-Options': 'Use an appropriate frame-ancestors policy or X-Frame-Options.',
  'X-Content-Type-Options': 'Consider X-Content-Type-Options: nosniff.',
  'Referrer-Policy': 'Review the intended referrer policy.',
  'Permissions-Policy': 'Review which browser features this application requires.'
}
const guidance = {
  headers: ['Reduced browser-side defense in depth or an unintended response policy.',
    'Review the header against the intended application behavior.',
    'The sampled header does not establish an exploitable vulnerability. Application behavior and other defenses were not verified.'],
  cookies: ['Depending on purpose, session or other sensitive data may receive less protection than intended.',
    'Configure attributes according to cookie purpose, transport and scope.',
    'Cookie purpose is inferred from its name. Browser acceptance, actual sensitivity and exploitability are not verified.'],
  redirects: ['Navigation may fail, expose plaintext traffic or lead to an unexpected destination.',
    'Review the redirect chain and enforce intended HTTPS destinations.',
    'Only sampled unauthenticated redirects were observed. No intercepted data or user impact was demonstrated.'],
  information: ['Detailed versions can help identify software requiring review.',
    'Remove unnecessary banners while maintaining patch management.',
    'A banner does not verify the installed version or confirm a vulnerable version.'],
  cors: ['Cross-origin access or intermediary caching may differ from the intended access policy.',
    'Review origin allowlists, credentials and cache variation for the sampled resource.',
    'Unauthenticated GET samples do not establish authenticated access, sensitive data exposure or browser exploitation.'],
  tls: ['Deprecated transport protocols may weaken protection for compatible clients.',
    'Review the endpoint TLS configuration.',
    'A sampled successful handshake does not establish traffic compromise or coverage of every endpoint.'],
  documents: ['Outdated disclosure contact information may delay handling security reports.',
    'Publish current contact and expiry information.',
    'The sampled document does not establish the effectiveness of the disclosure process.']
}
const missingHeaders = {
  'Content-Security-Policy': ['Missing Content Security Policy',
    'Content-Security-Policy was not found in the sampled HTTP response.',
    'An additional layer of protection against certain client-side attacks is missing.',
    'Deploy an appropriate CSP tailored to the application’s actual resources. Test with Report-Only before enforcing, then restrict script and other resource sources.',
    'The absence of CSP alone does not confirm an XSS vulnerability.'],
  'Strict-Transport-Security': ['Missing Strict Transport Security', 'Strict-Transport-Security was not observed in the sampled response.',
    'Compatible browsers may not remember to use HTTPS on later visits.', 'Enable HSTS on HTTPS after verifying HTTPS coverage; consider subdomains and preload separately.',
    'Absence does not demonstrate interception or an HTTPS downgrade.'],
  'X-Frame-Options': ['Missing X-Frame-Options', 'X-Frame-Options was not observed in the sampled response.',
    'Framing may be unrestricted unless another policy controls embedding.', 'Use appropriate CSP frame-ancestors or X-Frame-Options when needed.',
    'Missing X-Frame-Options alone does not confirm clickjacking; CSP and UI behavior may provide protection.'],
  'X-Content-Type-Options': ['Missing X-Content-Type-Options', 'X-Content-Type-Options was not observed in the sampled response.',
    'Some browsers may interpret content differently from the declared MIME type.', 'Serve correct Content-Type values and set X-Content-Type-Options: nosniff.',
    'No MIME-type confusion or executable upload was demonstrated.'],
  'Referrer-Policy': ['Missing Referrer-Policy', 'Referrer-Policy was not observed in the sampled response.',
    'The browser default may disclose more referrer information than intended.', 'Select a suitable explicit Referrer-Policy such as strict-origin-when-cross-origin where compatible.',
    'Browser defaults vary; no confidential referrer data was observed.'],
  'Permissions-Policy': ['Missing Permissions-Policy', 'Permissions-Policy was not observed in the sampled response.',
    'Browser feature access may be broader than required.', 'Explicitly restrict unused sensitive features and approved embedding origins.',
    'Browser defaults and permission prompts still apply; no feature misuse was demonstrated.']
}
const corsRecommendations = {
  credentialed_reflection: 'Replace arbitrary origin reflection with an explicit allowlist; enable credentials only for trusted origins that require them.',
  single_credentialed_reflection: 'Verify the sampled origin is intentionally trusted; restrict credentialed CORS to known application origins.',
  origin_reflection: 'Allow arbitrary origins only for intentionally public resources; otherwise use an explicit allowlist.',
  sample_reflection: 'Review whether the sampled origin should be allowed.',
  wildcard: 'Keep wildcard CORS only for intentionally public non-credentialed resources.',
  wildcard_credentials: 'Remove credentials or use a validated explicit allowed origin. Do not combine wildcard ACAO with credentialed requests.',
  invalid_origin_header: 'Emit one valid Access-Control-Allow-Origin value for each response.',
  null_origin_header: 'Avoid allowing null origins unless the use case is explicitly required and reviewed.',
  vary_origin_missing: 'Emit Vary: Origin on responses whose Access-Control-Allow-Origin depends on the request origin.',
  different_final_urls: 'Review redirect routing before comparing the origin policies of the same resource.'
}
const cookieImpact = {
  'Secure flag is missing': 'The cookie might be sent over unencrypted connections if HTTP is reachable.',
  'Cookie is accessible to JavaScript': 'Scripts running in the cookie scope can access the cookie; sensitive tokens may be exposed if script execution is compromised.',
  'SameSite policy is not explicitly set': 'Cross-site transmission depends on browser defaults rather than explicit application intent.',
  'Invalid SameSite attribute': 'Browsers may ignore the invalid attribute or apply their default behavior.',
  'SameSite=None requires Secure': 'Supporting browsers may reject the cross-site cookie.',
  'Cookie declares a Domain attribute': 'Eligible subdomains can share the cookie, extending its scope.',
  'Partitioned cookie requires Secure': 'Supporting browsers may reject the partitioned cookie.',
  'Duplicate security-relevant cookie attributes': 'Ambiguous configuration can lead to an unintended effective attribute.',
}
const list = value => Array.isArray(value) ? value : []

export function buildSecurityFindings(result, supplemental = {}) {
  const findings = []
  const add = (panel, severity, title, evidence, recommendation = '', potentialImpact, limitation) => {
    const [impact, action, constraint] = guidance[panel] || guidance.headers
    findings.push({ panel, severity, title, evidence: String(evidence || '—'),
      potentialImpact: potentialImpact || impact, recommendation: recommendation || action, limitation: limitation || constraint })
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
            finding.title, finding.detail, finding.recommendation || headerNotes[header.name],
            finding.code?.startsWith('csp_') ? 'The observed CSP may provide less restriction than intended for certain client-side content.' : undefined,
            finding.code?.startsWith('csp_') ? 'Static CSP analysis does not verify browser execution or prove XSS.' : undefined)
        }
      } else if (header.status === 'Missing') {
        const severity = ['Permissions-Policy', 'Referrer-Policy'].includes(header.name) ? 'info' : 'warning'
        const specific = missingHeaders[header.name]
        if (specific) {
          const [title, evidence, impact, recommendation, limitation] = specific
          add('headers', severity, title, evidence, recommendation, impact, limitation)
        } else add('headers', severity, header.name + ' missing', 'Not observed in the sampled HTTP response.', headerNotes[header.name])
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
          finding.recommendation || explainFinding({ title: finding.message }).fix,
          cookieImpact[finding.message] || (finding.message.startsWith('Invalid __') ? 'Supporting browsers may reject cookies that violate prefix restrictions.' : undefined))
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
    add('cors', finding.severity === 'warning' ? 'warning' : 'info', finding.title, finding.detail, corsRecommendations[finding.code])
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
  return CHECKS['server-side'].map(([id, name, anchor]) => {
    const source = ['headers', 'redirects', 'policies', 'information'].includes(id) ? result : supplemental[id]
    const status = source ? webSectionStatus('server-side', id, source) : null
    // Legacy standalone reports can contain an HSTS enrollment state instead
    // of the standardized API envelope used by the live dashboard.
    const normalized = id === 'preload' && !source?.api && ['preloaded', 'pending', 'unknown', 'removed', 'pending-removal'].includes(status)
      ? 'observed' : reportStatus(status ? { status } : null)
    return { name, panel: anchor.replace('web-panel-', ''), status: STATUS_LABELS[normalized] }
  })
}

// Zero findings only has meaning after at least one actual observation.
// Partial results with evidence remain exportable; a failed attempt alone does not.
export function securityOverviewState(result, supplemental = {}) {
  const findings = buildSecurityFindings(result, supplemental)
  const coverage = securityCoverage(result, supplemental)
  const attempted = Boolean(result || Object.values(supplemental).some(Boolean))
  const observed = coverage.some(item => ['Completed', 'No data'].includes(item.status)) ||
    Array.isArray(result?.security_headers) || Boolean(result?.cookie_security || result?.response_policies || result?.response_insights) ||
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
