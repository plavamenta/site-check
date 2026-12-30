// One action per underlying operation, not one request per coverage row.
// Base data fetched automatically on entry is reused; the manual checks
// continue through the same validation and cache policy as their own buttons.
export const CHECK_ALL_PLANS = {
  general: [
    ['base', 'Domain registration and TLS'], ['dns', 'DNS records'], ['dns-comparison', 'DNS resolver comparison'], ['ct', 'Certificate Transparency'],
    ['history', 'DNS history'], ['dns-security', 'DNS security']
  ],
  discovery: [
    ['addresses', 'Public IP discovery'], ['subfinder', 'Subfinder discovery'],
    ['verification', 'DNS verification (visible page)'], ['wildcard', 'Wildcard DNS'],
    ['cname', 'CNAME inspection (visible page)'], ['reverse', 'Reverse IP'],
    ['storage-dns', 'Cloud storage DNS'], ['storage-content', 'Cloud storage content']
  ],
  network: [
    ['base', 'Network and IP details'], ['bgp', 'BGP routing'], ['hosting', 'Infrastructure enrichment'],
    ['privacy', 'IP privacy']
  ],
  'server-side': [
    ['headers', 'Headers, cookies, redirects and response policies'], ['cors', 'CORS'],
    ['preflight', 'OPTIONS / preflight'], ['preload', 'HSTS preload'],
    ['documents', 'Public web documents'], ['tls', 'TLS capabilities']
  ],
  'client-side': [['html', 'Static HTML analysis'], ['resource-intelligence', 'Resource integrity & monitoring']],
  'threat-hunting': [['inventory', 'Static script collection, AST, obfuscation, YARA, findings and IOC extraction']]
}

// A panel's `retry` replaces its normal action and ignores the reason it was
// skipped by Check all (usually the very error being retried).
export function stepFor(step, again) {
  if (!again || !step?.retry) return step
  return { ...step, run: step.retry, skipReason: null }
}

const pause = () => new Promise(resolve => setTimeout(resolve, 60))

// Registering an action is separate from invoking it, because some panels
// mount only when expanded or when the batch is requested.
export async function runCheckPlan(plan, getStep, { signal, onStep = () => {}, wait = pause, maxWait = 300_000, registrationWait = 3_000 } = {}) {
  const outcomes = []
  for (const [id, label] of plan) {
    if (signal?.aborted) break
    onStep({ label, completed: outcomes.length, total: plan.length })
    const started = Date.now()
    let step = getStep(id)
    while ((!step || step.busy) && !signal?.aborted && Date.now() - started < (step ? maxWait : registrationWait)) {
      await wait()
      step = getStep(id)
    }
    if (signal?.aborted) break
    if (!step || step.busy || step.skipReason) {
      outcomes.push({ id, label, status: 'skipped', reason: step?.skipReason || 'Check unavailable or still busy' })
      continue
    }
    try {
      if (step.run) {
        await step.run()
        outcomes.push({ id, label, status: 'attempted' })
      } else {
        outcomes.push({ id, label, status: 'reused' })
      }
    } catch {
      outcomes.push({ id, label, status: 'failed', reason: 'Check could not be started' })
    }
    // Allow the existing React request state to publish before the next step.
    if (!signal?.aborted) await wait()
  }
  return outcomes
}
