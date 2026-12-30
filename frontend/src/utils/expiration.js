const DAY_MS = 86_400_000
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/

export function parseExpiration(value) {
  if (typeof value !== 'string' || (!DATE_ONLY.test(value) && !TIMESTAMP.test(value))) return null
  const date = value.slice(0, 10)
  const midnight = Date.parse(date)
  if (!Number.isFinite(midnight) || new Date(midnight).toISOString().slice(0, 10) !== date) return null
  const millis = Date.parse(value)
  return Number.isFinite(millis) ? { millis, dateOnly: DATE_ONLY.test(value) } : null
}

export function expirationStatus(value, now) {
  const parsed = parseExpiration(value)
  if (!parsed || !Number.isFinite(now)) return { status: 'unknown', days: null }
  // Registration providers may report only the date, not the time of expiry.
  // A date-only expiration is critical throughout that UTC calendar day.
  const days = parsed.dateOnly
    ? Math.floor(parsed.millis / DAY_MS) - Math.floor(now / DAY_MS)
    : Math.ceil((parsed.millis - now) / DAY_MS)
  if (parsed.dateOnly ? days < 0 : parsed.millis <= now) {
    return { status: 'expired', days: parsed.dateOnly ? days : -Math.floor((now - parsed.millis) / DAY_MS) || 0 }
  }
  return { status: days <= 7 ? 'critical' : days <= 30 ? 'soon' : 'later', days }
}


// Certificate renewal warnings are relative to the validity period, with
// upper bounds matching the previous 30/7-day policy for longer certificates.
// Compare precise elapsed time, not rounded display days.
export function certificateExpirationStatus(notBefore, notAfter, now) {
  const expiry = expirationStatus(notAfter, now)
  if (expiry.status === 'unknown' || expiry.status === 'expired') return expiry
  const start = parseExpiration(notBefore)
  const end = parseExpiration(notAfter)
  if (!start || !end || end.millis <= start.millis) return expiry
  const duration = end.millis - start.millis
  const remaining = end.millis - now
  const critical = Math.min(7 * DAY_MS, duration * 0.05)
  const warning = Math.min(30 * DAY_MS, duration * 0.20)
  return { ...expiry, status: remaining <= critical ? 'critical' : remaining <= warning ? 'soon' : 'later' }
}

export function certificateValidity(notBefore, notAfter, now) {
  const start = parseExpiration(notBefore)
  const end = parseExpiration(notAfter)
  if (!start || !end || start.millis > end.millis || !Number.isFinite(now)) return 'unknown'
  if (now < start.millis) return 'future'
  return now >= end.millis ? 'expired' : 'within'
}

export function endpointExpirySummary(endpoints, now) {
  const entries = endpoints.map(item => ({
    ip: item.ip,
    ...certificateExpirationStatus(item.ssl?.valid_from, item.ssl?.expiration_date, now)
  }))
  const order = ['expired', 'critical', 'soon', 'unknown', 'later']
  const status = order.find(value => entries.some(item => item.status === value)) || 'unknown'
  return { entries, status, count: entries.filter(item => item.status === status).length }
}
