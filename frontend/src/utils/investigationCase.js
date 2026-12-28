import { isHostname, getInitialTargetURL } from './analysisTarget.js'

export const CASE_KEY = 'sitecheck:script-investigations:v1'
export const PIVOT_SECTIONS = { general: 'Domain Intelligence', discovery: 'Infrastructure Discovery', network: 'Network Intelligence' }
const MAX_CASES = 5
const MAX_BYTES = 3 * 1024 * 1024

// Only a backend-approved, extracted domain candidate, never a URL or IP.
export function pivotHostname(candidate) {
  if (candidate?.type !== 'domain' || !candidate.providers?.length) return null
  const host = candidate.value?.replaceAll('[.]', '.')
  return isHostname(host) ? host : null
}

export function workspaceRoute(host, section) {
  if (!isHostname(host) || (!Object.hasOwn(PIVOT_SECTIONS, section) && section !== 'threat-hunting')) throw new Error('Invalid investigation target')
  return '/scan/' + encodeURIComponent(host) + '/' + section
}

export function captureHunting(previous, report, results = {}, now = new Date().toISOString()) {
  if (!report?.summary || !isHostname(report.hostname)) throw new Error('Collect scripts first.')
  const root = report.hostname
  const targetURL = getInitialTargetURL(root, report.target_url)
  const same = previous?.root === root && previous?.target_url === targetURL
  // ScriptInventoryData contains only metadata and static evidence. Do not
  // save the short-lived reputation authorization snapshot or raw bodies.
  const evidence = Object.fromEntries(['hostname', 'page_url', 'http_status', 'include_third_party',
    'status', 'summary', 'local_network', 'ast', 'obfuscation', 'yara', 'threat_findings', 'ioc',
    'truncated', 'api'].map(key => [key, report[key]]))
  evidence.scripts = (report.scripts || []).map(script => Object.fromEntries([
    'index', 'occurrences', 'kind', 'script_type', 'scope', 'hostname', 'url', 'final_url', 'sha256',
    'size_bytes', 'hash_basis', 'status', 'reason', 'local_network', 'ast', 'obfuscation', 'yara', 'ioc'
  ].map(key => [key, script[key]])))
  const reputation = Object.values(results).map(({ candidate, provider, report: result, error }) => ({
    candidate, provider, error, report: result ? {
      metrics: result.metrics, event_at: result.event_at, event_label: result.event_label, api: result.api
    } : null
  }))
  return { schema_version: 1, id: same ? previous.id : (globalThis.crypto?.randomUUID?.() || now + "-" + Math.random().toString(36).slice(2)),
    root, target_url: targetURL, created_at: same ? previous.created_at : now, updated_at: now,
    hunting: { ...evidence, reputation, candidates: (report.ioc_reputation?.candidates || []).map(({ type, value, providers, origin }) => ({ type, value, providers, origin })) }, pivots: same ? previous.pivots : [] }
}

export function addPivot(investigation, candidate, section, now = new Date().toISOString()) {
  const hostname = pivotHostname(candidate)
  if (!hostname || !Object.hasOwn(PIVOT_SECTIONS, section)) throw new Error('This indicator cannot be used for a domain investigation.')
  const prior = investigation.pivots.find(p => p.hostname === hostname)
  const pivot = prior || { hostname, indicator: candidate.value, opened_at: now, sections: {} }
  return { ...investigation, updated_at: now, pivots: [...investigation.pivots.filter(p => p.hostname !== hostname), {
    ...pivot, sections: { ...pivot.sections, [section]: pivot.sections[section] || null }
  }] }
}

export function capturePivot(investigation, hostname, section, evidence, now = new Date().toISOString()) {
  if (!Object.hasOwn(PIVOT_SECTIONS, section) || !investigation.pivots.some(p => p.hostname === hostname)) throw new Error('Unknown pivot.')
  return { ...investigation, updated_at: now, pivots: investigation.pivots.map(p =>
    p.hostname === hostname ? { ...p, sections: { ...p.sections, [section]: { ...p.sections[section], ...evidence, captured_at: now } } } : p) }
}

export function readCases(storage) {
  try {
    const raw = storage.getItem(CASE_KEY)
    if (!raw || raw.length > MAX_BYTES) return []
    const cases = JSON.parse(raw)
    return Array.isArray(cases) ? cases.filter(item => item?.schema_version === 1 &&
      typeof item.id === 'string' && isHostname(item.root) && item.hunting?.summary &&
      Array.isArray(item.pivots) && item.pivots.every(p => isHostname(p.hostname) && p.sections && typeof p.sections === 'object')).slice(0, MAX_CASES) : []
  } catch { return [] }
}

export function saveCase(storage, investigation) {
  const cases = [investigation, ...readCases(storage).filter(item => item.id !== investigation.id)]
  if (cases.length > MAX_CASES) throw new Error('Five investigations are already saved. Export and delete one first.')
  const raw = JSON.stringify(cases)
  if (new TextEncoder().encode(raw).length > MAX_BYTES) throw new Error('Local investigation storage limit reached. Export the evidence instead.')
  storage.setItem(CASE_KEY, raw)
  return cases
}

export function deleteCase(storage, id) {
  const cases = readCases(storage).filter(item => item.id !== id)
  storage.setItem(CASE_KEY, JSON.stringify(cases))
  return cases
}

export function caseExportRows(investigation) {
  const hunting = investigation.hunting
  return [
    ['Section', 'Target', 'Status / priority', 'Identifier / observation', 'Evidence'],
    ['Investigation', investigation.root, '', investigation.target_url, investigation.updated_at],
    ...Object.entries(hunting.summary).map(([name, value]) => ['Summary', investigation.root, '', name, value]),
    ...(hunting.scripts || []).map(s => ['Script inventory', investigation.root, s.status, s.sha256, {
      url: s.url, final_url: s.final_url, index: s.index, size_bytes: s.size_bytes, reason: s.reason
    }]),
    ...(hunting.threat_findings?.scripts || []).flatMap(s => s.findings.map(f => [
      'Threat finding', investigation.root, f.review_priority, f.rule_id, { sha256: s.sha256, references: s.references, ...f }
    ])),
    ...(hunting.ioc?.indicators || []).map(i => ['Indicator candidate', investigation.root, i.address_scope, i.value, i]),
    ...(hunting.reputation || []).map(r => ['IOC reputation', investigation.root, r.report?.api?.status || 'error', r.candidate.value, r]),
    ...investigation.pivots.flatMap(p => Object.entries(p.sections).map(([section, evidence]) =>
      ['Pivot ' + section, p.hostname, evidence ? 'Captured' : 'Not captured', p.indicator, evidence]))
  ]
}
