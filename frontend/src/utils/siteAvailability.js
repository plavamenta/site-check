// "Is the page there?" taken from responses the app already receives, so no
// extra request is sent. Kept in memory for the current investigation.
const SOURCES = [['headers', /^\/api\/server-side\/headers\/([^/]+)$/], ['html', /^\/api\/client-side\/([^/]+)$/]]

export function classifyPage(url, report) {
  let parsed
  try {
    parsed = new URL(url, 'http://sitecheck.local')
    if (parsed.origin !== 'http://sitecheck.local') return null
  } catch { return null }
  const { pathname, searchParams } = parsed
  const match = SOURCES.map(([source, pattern]) => [source, pattern.exec(pathname)]).find(([, found]) => found)
  if (!match || !report) return null
  const [source, found] = match
  let host
  try { host = decodeURIComponent(found[1]) } catch { return null }
  const scheme = searchParams.get('scheme') || 'https'
  const observation = (state, status = null) => ({ host, source, state, status, url: scheme + '://' + host + (searchParams.get('path') || '/'), checkedAt: report.api?.checked_at || null })
  const status = report.http_status
  if (Number.isInteger(status)) {
    if (status < 400) return observation('up', status)
    if (status === 429) return null
    if (status === 404 || status === 410) return observation('missing', status)
    // A bot challenge can arrive as 503; the site is up, it just does not serve us.
    if (report.api?.status === 'blocked') return observation('refused', status)
    return observation(status >= 500 ? 'server_error' : 'refused', status)
  }
  const code = report.api?.error?.code
  if (source === 'headers') {
    const redirects = report.https_redirects
    // A responding entry point or a blocked destination is not an outage.
    const otherAnswers = scheme === 'https' ? redirects?.http_available : redirects?.https_available
    if (otherAnswers || redirects?.blocked_destination || redirects?.[scheme]?.blocked) return null
  }
  if (code === 'TLS_FAILED') return observation('certificate')
  if (code === 'CONNECTION_FAILED') return observation('unreachable')
  return null
}

const hosts = new Map()
const listeners = new Set()
let sequence = 0

export function subscribeAvailability(listener) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function clearAvailability() {
  hosts.clear()
  sequence = 0
  for (const listener of listeners) listener()
}

export function noteAvailability(url, report) {
  const observation = classifyPage(url, report)
  if (!observation) return
  const existing = hosts.get(observation.host) || {}
  const key = observation.source
  const before = existing[key]
  const timestamp = Date.parse(observation.checkedAt)
  if (before && Number.isFinite(timestamp) && Number.isFinite(Date.parse(before.checkedAt)) && timestamp < Date.parse(before.checkedAt)) return
  hosts.set(observation.host, { ...existing, [key]: { ...observation, sequence: ++sequence } })
  for (const listener of listeners) listener()
}

// The newest answer wins: a later successful response removes the warning.
export function siteWarning(host) {
  const rows = Object.values(hosts.get(host) || {})
  // The observed time, not arrival time, decides which page was most recently
  // checked. Only combine observations for that exact scheme and path.
  rows.sort((a, b) => {
    const left = Date.parse(a.checkedAt), right = Date.parse(b.checkedAt)
    return Number.isFinite(left) && Number.isFinite(right) ? right - left || b.sequence - a.sequence : b.sequence - a.sequence
  })
  const problems = []
  for (const row of rows.filter(row => row.url === rows[0]?.url)) {
    if (row.state === 'up') break
    problems.push(row)
  }
  // A certificate failure explains an HTTPS connection that otherwise looks dead.
  return problems.find(row => row.state === 'certificate') || problems[0] || null
}
