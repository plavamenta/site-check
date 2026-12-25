import AnalysisState from '../shared/AnalysisState'
import ErrorNotice from '../shared/ErrorNotice'
import { useState } from 'react'
import { formatDateTime } from '../../utils/formatters'
import { formatEvidenceDate } from '../../utils/reputationEvidence'

function formatDate(value) {
  return formatDateTime(value, {
    unixSeconds: true
  })
}

function defang(value) {
  return String(value || '').replace(/https?:\/\//gi, s => s.replace('http', 'hxxp')).replaceAll('.', '[.]')
}

export default function VirusTotalReport({ report }) {
  const [showAll, setShowAll] = useState(false)
  if (!report) return null
  if (report.status !== 'ok') {
    return (report.error ? <ErrorNotice message={report.error} /> : <AnalysisState>No existing report available for this target.</AnalysisState>)
  }
  const stats = report.stats || {}
  const votes = report.votes || {}
  const categories = Object.entries(report.categories || {})
  const engines = showAll ? report.engines : report.engines.slice(0, 10)
  const fields = [
    ['Community Reputation', report.reputation ?? '—'],
    ['Harmless Votes', votes.harmless ?? '—'],
    ['Malicious Votes', votes.malicious ?? '—'],
    ['Last Analysis', formatDate(report.last_analysis_date)],
    ['Checked at (UTC)', formatEvidenceDate(report.api?.checked_at || report.checked_at)]
  ]
  return (
    <>
      <p className="data-source">Target: {defang(report.target)} · {report.cached ? "Cached" : "Live lookup"}</p>
      <div className="rep-stats">
        {['malicious', 'suspicious', 'harmless', 'undetected'].map(name => (
          <div className={'rep-stat rep-' + name} key={name}>
            <span>{name}</span>
            <strong>{stats[name] ?? '—'}</strong>
          </div>
        ))}
      </div>
      <p className="data-source">
        {report.total_engines} recorded engine outcomes ·
        {' '}Timeouts: {stats.timeout ?? '—'}
      </p>
      <div className="info-grid">
        {fields.map(([label, value]) => (
          <div className="info-card" key={label}>
            <span>{label}</span><strong>{value}</strong>
          </div>
        ))}
      </div>
      {report.final_url && (
        <p className="data-source">Final URL: {defang(report.final_url)}</p>
      )}
      <h4>Website Categories</h4>
      {categories.length ? (
        <div className="dns-table-wrapper">
          <table><thead><tr><th>Provider</th><th>Category</th></tr></thead>
            <tbody>{categories.map(([name, value]) => (
              <tr key={name}><td>{name}</td><td>{String(value)}</td></tr>
            ))}</tbody>
          </table>
        </div>
      ) : <AnalysisState>No categories available.</AnalysisState>}
      {report.tags?.length > 0 && (
        <p className="data-source">Tags: {report.tags.join(', ')}</p>
      )}
      <h4>Security Vendor Results</h4>
      <div className="dns-table-wrapper">
        <table><thead><tr><th>Engine</th><th>Category</th><th>Verdict</th></tr></thead>
          <tbody>{engines.map((item, index) => (
            <tr key={item.engine + index}>
              <td>{item.engine}</td>
              <td className={'rep-' + item.category}>{item.category || '—'}</td>
              <td>{item.result || '—'}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {report.engines.length > 10 && (
        <button type="button" className="rep-expand" onClick={() => setShowAll(!showAll)}>
          {showAll ? 'Show less' : 'Show all engines (' + report.engines.length + ')'}
        </button>
      )}
      <p className="data-source">
        Undetected means an engine did not flag the target, not that it verified safety.
      </p>
    </>
  )
}

