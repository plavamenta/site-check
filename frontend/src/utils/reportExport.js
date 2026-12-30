import { STATUS_LABELS, reportStatus } from './analysisStatus.js'
import { saveFile } from './saveFile.js'
import { REPORT_GROUPS } from './reportDefinitions.js'
import { TAB_ACCENTS } from './overviewAccents.js'

export const escapeHTML = value => String(value ?? '—').replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch])
export function reportFindings(report) {
  const seen = new Set()
  return (report.results || []).flatMap(row => {
    const baseKey = row.base_key || row.key
    if (report.mode === 'collected') {
      const signature = JSON.stringify([baseKey, row.target, row.data])
      if (seen.has(signature)) return []
      seen.add(signature)
    }
    const results = []
    for (const finding of Array.isArray(row.data?.findings) ? row.data.findings : []) {
      if (finding && typeof finding.title === 'string') results.push({ key: row.key, section: row.label, title: finding.title, severity: finding.severity || 'Review', evidence: finding.evidence || finding.detail || '' })
    }
    if (row.tab === 'threat-hunting' && baseKey.endsWith(':threat-findings')) {
      const threat = row.data?.threat_findings
      if (threat?.scripts_with_findings) results.push({ key: row.key, section: row.label, severity: 'Review', title: 'Static script evidence', evidence: threat.scripts_with_findings + ' unique scripts with findings; not a malware verdict.' })
    }
    if (row.tab === 'reputation' && row.data?.stats && ((row.data.stats.malicious || 0) + (row.data.stats.suspicious || 0) > 0)) {
      results.push({ key: row.key, section: row.label, severity: 'Review', title: 'Provider detections reported', evidence: (row.data.stats.malicious || 0) + ' malicious / ' + (row.data.stats.suspicious || 0) + ' suspicious engine reports' })
    }
    if (row.tab === 'reputation') {
      const counts = [
        ['total_reports', 'IP abuse reports'], ['url_count', 'Listed malware-related URLs'],
        ['malicious_count', 'Flagged public scans'], ['returned_count', 'Matching IOC records']
      ]
      for (const [key, title] of counts) {
        if (key === 'returned_count' && !baseKey.includes('threatfox')) continue
        if (Number.isFinite(row.data?.[key]) && row.data[key] > 0) results.push({ key: row.key, section: row.label, severity: 'Review', title, evidence: row.data[key] + ' provider records' })
      }
    }
    if (row.tab === 'client-side') {
      const summary = row.data?.summary
      const findings = baseKey.endsWith(':forms') ? [['cross_origin_forms', 'Cross-origin form actions'], ['http_forms', 'HTTP forms']] :
        baseKey.endsWith(':resources') ? [['mixed_content_references', 'Mixed content references']] : []
      for (const [key, title] of findings) if (summary?.[key] > 0) results.push({ key: row.key, section: row.label, severity: 'Review', title, evidence: summary[key] + ' static declarations' })
    }
    return results
  }).sort((a, b) => ({ critical: 0, high: 1, warning: 2, review: 3, info: 4 }[String(a.severity).toLowerCase()] ?? 5) - ({ critical: 0, high: 1, warning: 2, review: 3, info: 4 }[String(b.severity).toLowerCase()] ?? 5))
}
export const reportStatusLabel = row => row.status === 'cancelled' ? 'Cancelled' : STATUS_LABELS[reportStatus(row)]
export const evidenceEntries = data => Array.isArray(data)
  ? data.map((value, index) => ['Observation ' + (index + 1), value])
  : Object.entries(data || {}).filter(([, value]) => value !== undefined).map(([key, value]) => [key.replaceAll('_', ' '), value])
export const emptyEvidence = value => value == null || value === '' ||
  (typeof value === 'object' && Object.values(value).every(emptyEvidence))
export const missingEvidenceLabel = row => row.status === 'no_data' ? 'No data — no matching records were returned for this check.'
  : ['error', 'unavailable', 'blocked', 'rate_limited', 'cancelled'].includes(row.status) ? 'No evidence available for this check.'
    : 'No data — no evidence was returned for the selected fields.'
export function hostRows(row) {
  if ((row.base_key || row.key) !== 'discovery:subfinder' || !Array.isArray(row.data?.subdomains)) return null
  return row.data.subdomains.map(host => [host, (row.data.details?.[host] || []).join(', ')])
}
export function reportEvidenceEntries(row) {
  return evidenceEntries(hostRows(row) ? Object.fromEntries(Object.entries(row.data).filter(([k]) => !['details', 'subdomains'].includes(k))) : row.data)
}
const scalar = v => v == null || typeof v !== 'object'
const h = escapeHTML
function evidenceHTML(value) {
  if (emptyEvidence(value)) return '<span class="empty">No data</span>'
  if (scalar(value)) return h(value)
  if (Array.isArray(value)) {
    if (value.every(scalar)) return '<ul class="values">' + value.map(v => '<li>' + evidenceHTML(v) + '</li>').join('') + '</ul>'
    return value.map((v, i) => '<div class="record"><div class="record-label">Observation ' + (i + 1) + '</div>' + evidenceHTML(v) + '</div>').join('')
  }
  return '<dl class="fields">' + evidenceEntries(value).map(([label, v]) => '<div class="field"><dt>' + h(label) + '</dt><dd>' + evidenceHTML(v) + '</dd></div>').join('') + '</dl>'
}
function table(headers, rows) {
  return '<table><thead><tr>' + headers.map(label => '<th>' + h(label) + '</th>').join('') +
    '</tr></thead><tbody>' + rows.map(row => '<tr>' + row.map(value => '<td>' + value + '</td>').join('') + '</tr>').join('') + '</tbody></table>'
}
const statusBadge = row => '<span class="status status-' + h(reportStatus(row)) + '">' + h(reportStatusLabel(row)) + '</span>'
const date = value => value && Number.isFinite(Date.parse(value)) ? new Date(value).toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC').replace(/Z$/, ' UTC') : 'Not available'
const paperAccents = { general: '#866300', discovery: '#08796d', network: '#225f96', reputation: '#a63c58', 'server-side': '#65489e', 'client-side': '#97571f', 'threat-hunting': '#8b563f' }
export function renderReportHTML(report) {
  const groups = REPORT_GROUPS.map(group => ({ ...group, results: report.results.filter(row => row.tab === group.tab) })).filter(g => g.results.length)
  const completed = report.results.filter(row => row.status === 'ok').length
  const noData = report.results.filter(row => row.status === 'no_data').length
  const partial = report.results.filter(row => row.status === 'partial').length
  const incomplete = report.results.length - completed - noData - partial
  const findings = reportFindings(report)
  const detail = row => {
    const hosts = hostRows(row)
    const evidence = reportEvidenceEntries(row)
    return '<section class="check"><div class="check-title"><h3>' + h(row.label) + '</h3>' + statusBadge(row) + '</div>' +
      '<div class="metadata"><div><b>Target</b> ' + h(row.target || 'Not available') + '</div><div><b>Source</b> ' + h(row.source) + '</div>' + (row.provider_target && row.provider_target !== row.target ? '<div><b>Provider target</b> ' + h(row.provider_target) + '</div>' : '') + '<div><b>Checked at</b> ' + h(date(row.checked_at)) + '</div><div><b>Evidence</b> ' + (row.reused ? 'Previously collected' : row.cached ? 'Cached' : 'New lookup') + (row.reused && row.cached ? ' · Cached' : '') + (row.observation ? ' · API call ' + row.observation : '') + '</div></div>' +
      (row.error ? '<p class="notice error">' + h(row.error.message) + '</p>' : '') +
      (row.warnings || []).map(w => '<p class="notice">' + h(w) + '</p>').join('') +
      (row.status === 'no_data' || emptyEvidence(row.data) ? '<p class="notice empty">' + h(missingEvidenceLabel(row)) + '</p>' : '') +
      (emptyEvidence(row.data) ? '' : '<dl class="fields">' + evidence.map(([label, value]) => '<div class="field"><dt>' + h(label) + '</dt><dd>' + evidenceHTML(value) + '</dd></div>').join('') + '</dl>') +
      (hosts?.length ? '<h4>Discovered hostnames · ' + hosts.length + '</h4>' + table(['Hostname', 'Discovery providers'], hosts.map(([host, sources]) => [h(host), h(sources || 'No data')])) : hosts ? '<p class="empty">No data — no hostnames included.</p>' : '') + '</section>'
  }
  const styles = `
    @page { size:A4; margin:15mm 14mm 17mm; }
    * { box-sizing:border-box; }
    body { font: 10.5pt/1.45 system-ui,Arial,sans-serif; color:#212933; background:white; max-width:920px; margin:32px auto; padding:0 24px; overflow-wrap:anywhere; }
    header { border-top:5px solid #08796d; border-bottom:1px solid #c7cfd4; padding:18px 0; margin-bottom:20px; }
    .brand { font:bold 13pt Georgia,serif; color:#08796d; }
    h1,h2,h3,h4 { color:#1d2834; break-after:avoid-page; page-break-after:avoid; }
    h1 { font:bold 25pt/1.15 Georgia,serif; margin:8px 0; }
    h2 { font:bold 17pt/1.25 Georgia,serif; margin:22px 0 10px; }
    h3 { font:bold 13pt/1.3 Georgia,serif; margin:0; }
    h4 { font-size:10.5pt; margin:13px 0 7px; }
    p { margin:7px 0; }
    .header-meta,.metadata { color:#43505d; font-size:9pt; }
    .header-meta div,.metadata div { margin:3px 0; }
    .header-meta b,.metadata b { color:#212933; margin-right:5px; }
    .metrics { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:8px; margin:14px 0; break-inside:avoid; }
    .metric { border:1px solid #c7cfd4; border-top:3px solid #08796d; padding:9px; }
    .metric b { display:block; font-size:19pt; font-variant-numeric:tabular-nums; }
    .metric span { font-size:8.5pt; }
    table { width:100%; border-collapse:collapse; table-layout:fixed; margin:8px 0 14px; font-size:9pt; }
    th,td { text-align:left; vertical-align:top; border:1px solid #d1d7dc; padding:6px 8px; overflow-wrap:anywhere; }
    th:first-child { width:47%; }
    th { background:#eaf0f2; color:#283746; font-weight:700; }
    thead { display:table-header-group; } tr { break-inside:avoid; page-break-inside:avoid; }
    .status { display:inline-block; font-size:8.5pt; font-weight:700; border:1px solid currentColor; padding:2px 6px; color:#475569; }
    .status-observed { color:#146548; } .status-partial,.status-rate_limited,.status-blocked { color:#895311; } .status-error { color:#aa3344; }
    .module { --ink:#08796d; --accent:#66d9c7; margin-top:26px; }
    .module > h2 { color:var(--ink); border-top:3px solid var(--accent); border-bottom:1px solid #d1d7dc; padding:10px 0; }
    .check { margin:17px 0 25px; }
    .check-title { display:flex; align-items:baseline; justify-content:space-between; gap:10px; border-bottom:1px solid #c7cfd4; padding:0 0 6px; break-after:avoid-page; }
    .metadata { display:grid; grid-template-columns:1fr 1fr; gap:3px 12px; padding:7px 0; break-inside:avoid; }
    .notice { padding:7px 9px; background:#f6f4ea; border-left:2px solid #a88637; font-size:9pt; }
    .error { background:#fff2f2; border-color:#aa3344; } .empty { color:#535f6b; font-style:italic; }
    .fields { margin:6px 0; } .field { margin:0; padding:5px 0; border-bottom:1px solid #e3e8ec; }
    dt { font-weight:700; text-transform:capitalize; color:#415163; font-size:9pt; break-after:avoid-page; }
    dd { margin:2px 0 0; } dd>.fields { border-left:1px solid #d1d7dc; padding-left:11px; }
    .record { border-left:2px solid #c7cfd4; padding:6px 10px; margin:5px 0; }
    .record-label { font-size:8.5pt; font-weight:700; color:#536374; break-after:avoid-page; }
    .values { margin:3px 0; padding-left:18px; } .values li { break-inside:avoid; }
    footer { margin-top:24px; border-top:1px solid #c7cfd4; padding-top:10px; font-size:9pt; }
    @media print { body { max-width:none; margin:0; padding:0; print-color-adjust:exact; -webkit-print-color-adjust:exact; } h2,h3,h4 { orphans:2; widows:2; } }
    @media screen and (max-width:600px) { .metrics,.metadata { grid-template-columns:repeat(2,minmax(0,1fr)); } body { padding:0 12px; } }
  `
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>Site/Check. — ' + h(report.target) +
    '</title><style>' + styles + '</style></head><body><header><div class="brand">Site/Check.</div><h1>Investigation Report</h1><div class="header-meta"><div><b>Target</b> ' + h(report.target_url || report.target) + '</div><div><b>Investigation scope</b> ' + h(report.investigation_scope || 'See each observation') + '</div><div><b>Generated</b> ' + h(date(report.generated_at)) + '</div><div><b>Mode</b> ' + h(report.mode === 'collected' ? 'Previously collected evidence · ' + report.collected_calls + ' API calls' : 'Selected analyses') + (report.cancelled ? ' · Cancelled / partial report' : '') + '</div>' + (report.sample ? '<div><b>Sample data</b> recorded on ' + h(date(report.sample.recorded_at)) + '; not a live check.</div>' : '') + '</div></header>' +
    '<h2>Investigation Summary</h2><div class="metrics">' + [[completed,'Completed'],[noData,'No data'],[partial,'Partial'],[incomplete,'Incomplete / failed']].map(([count,label]) => '<div class="metric"><b>' + count + '</b><span>' + label + '</span></div>').join('') + '</div>' +
    table(['Analysis', 'Status', 'Checked at (UTC)'], groups.flatMap(group => group.results.map(row => [h(group.label) + ' · ' + h(row.label), statusBadge(row), h(date(row.checked_at))]))) +
    '<h2>Key findings</h2>' + (findings.length ? table(['Severity','Finding','Evidence'], findings.map(f => [h(f.severity), h(f.title) + '<small> · ' + h(f.section) + '</small>', h(f.evidence)])) : '<p>No key findings in the selected evidence. This does not establish safety.</p>') +
    groups.map(group => '<section class="module" style="--ink:' + (paperAccents[group.tab] || '#08796d') + ';--accent:' + (TAB_ACCENTS[group.tab] || '#66d9c7') + '"><h2>' + h(group.label) + '</h2>' + group.results.map(detail).join('') + '</section>').join('') +
    '<footer><h2>Data sources &amp; limitations</h2><ul>' + (report.limitations || []).map(s => '<li>' + h(s) + '</li>').join('') + '</ul></footer></body></html>'
}
export function printReport(report) {
  const preview = window.open('', '_blank')
  if (!preview) throw new Error('The print window was blocked. Allow pop-ups or export HTML and print that file.')
  preview.opener = null
  preview.document.open()
  preview.document.write(renderReportHTML(report))
  preview.document.close()
  preview.focus()
  preview.print()
}
export function downloadReport(report, format) {
  const filename = report.target + '-investigation-report'
  if (format === 'json') saveFile(filename + '.json', JSON.stringify(report, null, 2), 'application/json')
  if (format === 'html') saveFile(filename + '.html', renderReportHTML(report), 'text/html;charset=utf-8')
}
