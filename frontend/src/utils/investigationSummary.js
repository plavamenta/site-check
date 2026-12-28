import { CHECKS, reportStatus, lastAnalysisTime } from './analysisStatus.js'

export function summaryChecks(checks, report, domain, scope) {
  const merged = { ...checks }
  if (!report || report.target !== domain || report.mode === 'collected') return merged
  for (const result of report.results || []) {
    if (result.status === 'cancelled' || !Object.hasOwn(CHECKS, result.tab)) continue
    if (['discovery', 'network'].includes(result.tab) && report.investigation_scope !== scope) continue
    let id = result.key.split(':').at(-1)
    if (result.tab === 'client-side') id = 'html' // same static HTML endpoint
    if (result.tab === 'server-side' && ['policies', 'information'].includes(id)) id = 'headers'
    if (!CHECKS[result.tab].some(([key]) => key === id)) continue
    const original = merged[result.tab]?.[id]
    // Never replace live UI evidence (which may concern another URL or IP).
    if (original && original.status !== 'not_checked' && !original.reportKey) continue
    if (original?.reportKey && original.status === 'observed' && reportStatus(result) !== 'observed') continue
    merged[result.tab] = { ...merged[result.tab], [id]: {
      status: reportStatus(result), checkedAt: result.checked_at, cached: result.cached, target: result.target,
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
