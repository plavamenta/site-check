import { useCheckAllStep } from '../../hooks/useCheckAll'
import { useAnalysisCheck } from '../../hooks/useAnalysisStatus'
import { useState } from 'react'
import { useDomainHistory } from '../../hooks/useDomainHistory'
import { currentDNSMatch, filterHistory } from '../../utils/history'
import { formatDateTime } from '../../utils/formatters'
import HistoryControls, { HistoryPagination } from './HistoryControls'
import InfoGrid from './InfoGrid'

const PAGE_SIZE = 10
const MATCH = {
  match: ['Current DNS match', 'later'],
  not_observed: ['Not seen in current lookup', 'unknown'],
  unknown: ['Current status unknown', 'unknown']
}

export default function DNSHistory({ domain, domainData }) {
  const state = useDomainHistory(domain, 'dns-history', 'resolutions')
  const { report } = state
  useCheckAllStep('history', () => state.lookup(), { busy: state.pending })
  useAnalysisCheck('general', 'history', report, { loading: state.pending, error: state.error })
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)
  const rows = (report?.resolutions || []).map(row => ({
    ...row, currentStatus: currentDNSMatch(row.ip, domainData, domain)
  }))
  const filtered = filterHistory(rows, query, row => [row.ip, row.resolver, MATCH[row.currentStatus][0]])
  const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, pages)
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)

  return <div className="domain-inner-content history-panel">
    <p className="panel-description">
      Lookup past and current IP resolutions recorded for {domain}. By selecting lookup, you send
      this hostname to VirusTotal using the configured API key. This does not submit files or URLs for scanning.
    </p>
    <HistoryControls state={state} label="Look up DNS history" />
    {report && ['ok', 'partial', 'no_data'].includes(report.api.status) && <>
      <InfoGrid fields={[
        { label: 'Observations returned', value: report.total_returned },
        { label: 'Unique IP addresses', value: report.unique_ips },
        { label: 'Provider-reported total', value: report.provider_total ?? 'Not reported' }
      ]} />
      {rows.length > 0 && <>
        <div className="history-actions">
          <input aria-label="Search historical DNS resolutions" placeholder="Filter IP addresses or sources"
            value={query} onChange={event => { setQuery(event.target.value); setPage(1) }} />
        </div>
        <div className="dns-table-wrapper history-table">
          <table>
            <thead><tr><th>IP address</th><th>Record family</th><th>Observed at</th><th>Resolver</th><th>Current DNS</th></tr></thead>
            <tbody>{visible.map(row => <tr key={JSON.stringify([row.ip, row.observed_at, row.resolver])}>
              <td><strong>{row.ip}</strong></td>
              <td>{row.version === 4 ? 'IPv4 / A' : 'IPv6 / AAAA'}</td>
              <td>{formatDateTime(row.observed_at, { utc: true, compact: true })}</td>
              <td>{row.resolver || 'Not reported'}</td>
              <td><span className={`expiry-badge expiry-${MATCH[row.currentStatus][1]}`}>{MATCH[row.currentStatus][0]}</span></td>
            </tr>)}</tbody>
          </table>
        </div>
        {filtered.length === 0 && <p className="data-source">No matching observations.</p>}
        <p className="data-source">{filtered.length} matching observations out of {rows.length} returned.</p>
        <HistoryPagination page={currentPage} total={pages} setPage={setPage} />
      </>}
    </>}
    <p className="data-source">
      Observed dates are provider observations, not DNS change dates or continuous validity intervals.
      A current DNS match only means an address was also seen in the current lookup in Site/Check.
      This is IP resolution history, not a full history of all DNS record types.
    </p>
  </div>
}
