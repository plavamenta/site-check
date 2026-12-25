import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import { useState } from 'react'
import { useDomainHistory } from '../../hooks/useDomainHistory'
import { certificateValidity } from '../../utils/expiration'
import { filterHistory } from '../../utils/history'
import { formatDateOnly, formatDateTime } from '../../utils/formatters'
import HistoryControls, { HistoryPagination } from './HistoryControls'
import InfoGrid from './InfoGrid'

const PAGE_SIZE = 10
const VALIDITY = {
  within: ['Within validity period', 'later'],
  expired: ['Expired', 'expired'],
  future: ['Not yet valid', 'soon'],
  unknown: ['Validity unknown', 'unknown']
}

export default function CertificateHistory({ domain }) {
  const state = useDomainHistory(domain, 'certificate-history', 'certificates')
  const { report, receivedAt } = state
  useCheckAllStep('ct', () => state.lookup(), { busy: state.pending })
  useAnalysisCheck('general', 'ct', report, { loading: state.pending, error: state.error })
  const [query, setQuery] = useState('')
  const [validity, setValidity] = useState('all')
  const [page, setPage] = useState(1)
  const rows = (report?.certificates || []).map(item => ({
    ...item, validity: certificateValidity(item.not_before, item.not_after, receivedAt)
  }))
  const filtered = filterHistory(rows, query, row => [
    row.common_name, row.issuer, row.serial_number, row.id, row.names
  ]).filter(row => validity === 'all' || row.validity === validity)
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, pages)
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)

  return <div className="domain-inner-content history-panel">
    <p className="panel-description">
      Search public CT records for {domain} and its descendants. This sends the hostname to crt.sh;
      no hosts are contacted directly.
    </p>
    <HistoryControls state={state} label="Look up certificates" />

    {report && ['ok', 'partial', 'no_data'].includes(report.api.status) && <>
      <InfoGrid fields={[
        { label: 'Certificate entries observed', value: report.total_observed },
        { label: 'Unique DNS names', value: report.unique_names },
        { label: 'Distinct issuer names', value: report.unique_issuers }
      ]} />
      <p className="data-source">Completed queries: {report.queries_completed}/{report.queries_expected}.
        Counts describe the fetched records, not all certificates ever issued. Distinct precertificate and
        final-certificate IDs may refer to the same issuance.</p>
      {rows.length > 0 && <>
        <div className="history-actions">
          <input aria-label="Search certificate history" placeholder="Filter names, issuers or certificate IDs"
            value={query} onChange={event => { setQuery(event.target.value); setPage(1) }} />
          <select aria-label="Filter certificate validity" value={validity}
            onChange={event => { setValidity(event.target.value); setPage(1) }}>
            <option value="all">All validity periods</option>
            {Object.entries(VALIDITY).map(([key, [label]]) => <option key={key} value={key}>{label}</option>)}
          </select>
        </div>
        <div className="dns-table-wrapper history-table">
          <table>
            <thead><tr><th>Certificate</th><th>Issuer</th><th>CT log entry</th><th>Validity period</th><th>Logged DNS names</th></tr></thead>
            <tbody>
              {visible.map(row => <tr key={row.id}>
                <td>
                  <strong>{row.common_name || row.names[0] || 'Unknown'}</strong>
                  <div className="data-source">
                    {/^\d+$/.test(row.id) ? <a href={`https://crt.sh/?id=${row.id}`}
                      target="_blank" rel="noopener noreferrer">crt.sh #{row.id} ↗</a> : 'Unknown certificate ID'}
                  </div>
                  {row.serial_number && <details><summary>Serial number</summary><code>{row.serial_number}</code></details>}
                </td>
                <td>{row.issuer || 'Not available'}</td>
                <td>{formatDateTime(row.logged_at, { utc: true, compact: true, fallback: '—' })}</td>
                <td>
                  <span className={`expiry-badge expiry-${VALIDITY[row.validity][1]}`}>{VALIDITY[row.validity][0]}</span>
                  <div className="data-source">From: {formatDateOnly(row.not_before, { month: 'short', fallback: '—' })}</div>
                  <div className="data-source">Until: {formatDateOnly(row.not_after, { month: 'short', fallback: '—' })}</div>
                </td>
                <td>
                  <details>
                    <summary>{row.names.length} {row.names.length === 1 ? 'name' : 'names'}</summary>
                    <ul className="history-names">{row.names.map(name => <li key={name}>{name}</li>)}</ul>
                  </details>
                </td>
              </tr>)}
            </tbody>
          </table>
        </div>
        {filtered.length === 0 && <p className="data-source">No matching certificate entries.</p>}
        <p className="data-source">{filtered.length} matching entries out of {rows.length} returned.</p>
        <HistoryPagination page={currentPage} total={pages} setPage={setPage} />
      </>}
      {rows.length === 0 && report.api.status === 'partial' && <p className="data-source">No entries available from the completed queries; coverage is incomplete.</p>}
    </>}
    <p className="data-source">
      Logged names include CN/SAN evidence returned by crt.sh, limited to the selected hostname and descendants.
      They are not a complete SAN extraction or proof that a hostname is active, that the certificate is trusted,
      or that it is currently deployed.
    </p>
  </div>
}
