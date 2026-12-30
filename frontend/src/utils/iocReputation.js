import { reportStatus, reportTime, summarizeChecks } from './analysisStatus.js'

export const METRIC_LABELS = {
  malicious: 'Malicious', suspicious: 'Suspicious', harmless: 'Harmless',
  undetected: 'Undetected', timeout: 'Timeout', 'confirmed-timeout': 'Confirmed timeout',
  failure: 'Failed engines', 'type-unsupported': 'Unsupported type', total_engines: 'Total engines',
  abuse_confidence_score: 'Abuse confidence / 100', total_reports: 'Reports (90 days)',
  distinct_reporters: 'Distinct reporters', url_count: 'Host-associated URLs',
  returned_count: 'Returned records', online_count: 'Online (returned URLs)',
  offline_count: 'Offline (returned URLs)', max_ioc_confidence: 'Highest listed IOC confidence / 100'
}

export const PROVIDER_NOTES = {
  VirusTotal: 'Existing report lookup. VirusTotal may scan or retain queried indicators and make them available to its community.',
  ThreatFox: 'Exact hostname or public IP records; IP:port matches do not prove website compromise.',
  URLhaus: 'Host-associated malware URL records, not an exact URL verdict.',
  AbuseIPDB: 'IP abuse reports in the last 90 days, not proof of malicious JavaScript.'
}

export function resultKey(indicatorId, provider) {
  return indicatorId + ':' + provider
}

export function reputationCoverage(results, busy = false) {
  const rows = Object.values(results).map(entry => ({
    status: reportStatus(entry.report, { error: entry.error, failure: entry.failure }),
    checkedAt: reportTime(entry.report)
  }))
  if (busy) rows.push({ status: 'checking' })
  return summarizeChecks(rows)
}

export function resultMatches(report, snapshotId, candidate, provider) {
  return report?.snapshot_id === snapshotId && report.indicator_id === candidate.indicator_id &&
    report.value === candidate.value && report.type === candidate.type && report.provider === provider &&
    report.api?.source === provider && report.api?.target === candidate.value &&
    report.metrics && typeof report.metrics === 'object' && !Array.isArray(report.metrics)
}

export function reputationExportRows(results) {
  return Object.values(results).map(({ candidate, provider, report, error, failure }) => ({
    indicator: candidate.value,
    type: candidate.type,
    provider,
    origin: candidate.origin,
    hash_bases: candidate.hash_bases?.join(', ') ?? '',
    status: reportStatus(report, { error, failure }),
    metrics: JSON.stringify(report?.metrics ?? {}),
    event_at: report?.event_at ?? '',
    event_label: report?.event_label ?? '',
    checked_at: reportTime(report) ?? '',
    cached: report?.api?.cached ?? '',
    error: report?.api?.error?.message ?? error ?? ''
  }))
}
