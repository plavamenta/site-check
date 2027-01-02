import { canImportObservation } from './analysisRequestIdentity.js'
import { CHECKS, reportStatus, lastAnalysisTime, panelCoverage } from './analysisStatus.js'
import { reportFindings } from './reportExport.js'
import { statusReason } from './retry.js'

export function summaryChecks(checks, report, domain, scope) {
  const merged = { ...checks }
  if (!report || report.target !== domain || report.mode === 'collected') return merged
  for (const result of report.results || []) {
    if (result.status === 'cancelled' || !Object.hasOwn(CHECKS, result.tab)) continue
    if (['discovery', 'network'].includes(result.tab) && report.investigation_scope !== scope) continue
    const id = result.key.split(':').at(-1)
    if (!CHECKS[result.tab].some(([key]) => key === id)) continue
    const original = merged[result.tab]?.[id]
    // The report can supersede a live observation only for a known identical
    // target, with a newer timestamp and a completed outcome. Preserve running
    // checks, historical usable observations on failed retries, and other URLs/IPs.
    if (original && original.status !== 'not_checked') {
      const identical = !!original.target && !!result.target && address(original.target) === address(result.target)
      const completed = COMPLETE.has(reportStatus(result))
      if (original.status === 'checking' || !identical || !completed || !canImportObservation(result) ||
          time(result.checked_at) <= time(original.checkedAt)) continue
    }
    merged[result.tab] = { ...merged[result.tab], [id]: {
      status: reportStatus(result), checkedAt: result.checked_at, cached: result.cached, target: result.target,
      reason: statusReason(reportStatus(result), { report: result }),
      detail: 'Report evidence · ' + result.label, reportKey: result.key
    } }
  }
  return merged
}

export function reportSummaryMetrics(report, domain, scope) {
  if (!report || report.target !== domain || report.mode === 'collected') return {}
  const usable = row => ['ok', 'no_data', 'partial'].includes(row?.status)
  const find = key => report.results.find(row => row.key === key && usable(row))
  const subdomains = report.investigation_scope === scope ? find('discovery:subfinder')?.data?.total_found : null
  const endpoints = find('general:tls')?.data?.endpoints || []
  const certs = endpoints.filter(e => e.ssl?.certificate_present || e.ssl?.fingerprint_sha256 || e.ssl?.expiration_date)
  const assessed = certs.filter(e => typeof e.ssl?.valid === 'boolean')
  const vt = find('reputation:virustotal-domain')?.data?.stats
  return {
    subdomains: subdomains ?? null,
    tls: assessed.length ? assessed.filter(e => e.ssl.valid === true).length + ' / ' + certs.length : null,
    reputation: vt && Number.isFinite(vt.malicious) && Number.isFinite(vt.suspicious) ? (vt.malicious + vt.suspicious) + ' flagged' : null,
    time: lastAnalysisTime(report.results.map(r => r.checked_at))
  }
}

const SEVERITY = { critical: 0, high: 1, warning: 2, review: 3, medium: 3, informational: 4, info: 4, low: 5 }
// One severity vocabulary for live, provider and report findings.
export function severityLevel(value) {
  const level = String(value || '').toLowerCase()
  if (['critical', 'high', 'warning', 'low'].includes(level)) return level
  return ['info', 'informational'].includes(level) ? 'informational' : 'review'
}
export const SEVERITY_LABELS = { critical: 'Critical', high: 'High', warning: 'Warning', review: 'Review', informational: 'Informational', low: 'Low' }
const PHRASES = { critical: 'critical', high: 'high', warning: 'warning', review: 'to review', informational: 'informational', low: 'low' }

// The short answer shown above the findings.
export function findingsConclusion(findings, observed) {
  if (!findings.length) return observed
    ? 'No findings in the completed checks. This does not establish safety.'
    : 'No conclusion yet: no check has returned usable results.'
  const counts = Object.keys(PHRASES).map(level => [level, findings.filter(f => severityLevel(f.severity) === level).length])
    .filter(([, count]) => count)
  const total = findings.length + (findings.length === 1 ? ' finding' : ' findings')
  if (counts.length === 1) return total + ', ' + (findings.length === 1 ? '' : 'all ') + PHRASES[counts[0][0]] + '.'
  return total + ': ' + counts.map(([level, count]) => count + ' ' + (level === 'warning' && count > 1 ? 'warnings' : PHRASES[level])).join(', ') + '.'
}

const COMPLETE = new Set(['observed', 'no_data'])
const time = value => Date.parse(value) || 0
const address = value => {
  if (!value) return ''
  try { return new URL(value).href } catch { return String(value).toLowerCase().replace(/\.$/, '') }
}

// Live findings and report findings are merged observation by observation:
// the same check, URL and scope. A newer complete observation replaces an older
// one (also when it found nothing); everything else is kept.
export function mergeFindings({ checks = {}, overview = {}, report = null, domain, scope }) {
  const live = (tab, id) => checks[tab]?.[id]?.reportKey ? null : checks[tab]?.[id]
  const usableReport = report && report.target === domain ? report : null
  const rows = (usableReport?.results || []).filter(row => !['discovery', 'network'].includes(row.tab) || usableReport.investigation_scope === scope)
  const checkId = row => (row.base_key || row.key).split(':').at(-1)

  const collected = Object.entries(overview).flatMap(([tab, evidence]) => (evidence?.findings || []).map(finding => {
    const ids = finding.check ? [finding.check]
      : finding.panel ? panelCoverage(finding.panel, { [tab]: checks[tab] }).map(row => row.id).filter(id => checks[tab]?.[id]) : []
    const observed = ids.map(id => ({ id, row: live(tab, id) })).filter(entry => entry.row)
    const target = observed[0]?.row.target || evidence.target
    return { ...finding, tab, target, ids, observed, checkedAt: lastAnalysisTime(observed.map(entry => entry.row.checkedAt), observed.length ? null : evidence.checkedAt) }
  }))
  const current = collected.filter(finding => !finding.observed.length || !finding.observed.every(({ id, row }) =>
    rows.some(other => canImportObservation(other) && other.tab === finding.tab && checkId(other) === id && ['ok', 'no_data'].includes(other.status) &&
      address(other.target) === address(row.target) && time(other.checked_at) > time(row.checkedAt))))

  const fromReport = usableReport ? reportFindings({ ...usableReport, results: rows }).flatMap(finding => {
    const row = rows.find(other => other.key === finding.key)
    if (!row) return []
    const id = checkId(row)
    const observation = live(row.tab, id)
    if (observation && COMPLETE.has(observation.status) && address(observation.target) === address(row.target) &&
        (!canImportObservation(row) || time(observation.checkedAt) >= time(row.checked_at))) return []
    const duplicate = current.some(other => other.tab === row.tab && other.title === finding.title &&
      other.ids.includes(id) && address(other.target) === address(row.target))
    return duplicate ? [] : [{ ...finding, tab: 'report', panel: 'report-' + finding.key, detail: finding.evidence,
      target: row.target || usableReport.target_url, checkedAt: row.checked_at, source: row.tab }]
  }) : []

  return [...current.map(finding => {
    const clean = { ...finding }
    delete clean.ids
    delete clean.observed
    return clean
  }), ...fromReport].sort((a, b) => (SEVERITY[String(a.severity).toLowerCase()] ?? 9) - (SEVERITY[String(b.severity).toLowerCase()] ?? 9))
}
