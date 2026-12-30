// One vocabulary for "what failed, why, and what reruns it", shared by the
// workspace coverage lists, DomainInfoProvider and Report Builder.
const RETRYABLE = new Set(['partial', 'unavailable', 'error', 'blocked', 'rate_limited', 'cancelled'])
export const needsRetry = status => RETRYABLE.has(status)

const FALLBACK = {
  partial: 'Only part of the evidence could be collected.',
  unavailable: 'The source did not return usable data.',
  blocked: 'The request was blocked or refused.',
  rate_limited: 'The provider request limit was reached.',
  error: 'The check did not complete.',
  cancelled: 'The run was cancelled before this check finished.'
}

export function statusReason(status, { report, error } = {}) {
  if (!needsRetry(status)) return null
  const api = report?.api
  const text = [error?.message, error, api?.error?.message, report?.error?.message, report?.error,
    api?.warnings?.[0], report?.warnings?.[0], report?.note]
    .find(value => typeof value === 'string' && value.trim())
  if (text) return /[.!?]$/.test(text.trim()) ? text.trim() : text.trim() + '.'
  if (report?.truncated) return 'A response limit was reached, so the result is incomplete.'
  return FALLBACK[status]
}

// Several coverage rows can come from one operation; retry runs it once.
const SHARED_STEPS = {
  general: { registration: 'base', tls: 'base' },
  network: { base: 'base', mapping: 'base' },
  'server-side': { redirects: 'headers', policies: 'headers', information: 'headers' },
  'client-side': Object.fromEntries(['dependencies', 'resources', 'forms', 'iframes', 'websockets', 'tracking', 'redirects'].map(id => [id, 'html'])),
  'threat-hunting': Object.fromEntries(['local-network', 'static-analysis', 'obfuscation', 'yara', 'threat-findings', 'ioc-extraction'].map(id => [id, 'inventory']))
}
// Manual IOC lookups are started per indicator, never repeated automatically.
export function retryStep(tab, id) {
  if (tab === 'threat-hunting' && ['ioc-reputation', 'ml'].includes(id)) return null
  return SHARED_STEPS[tab]?.[id] ?? id
}
