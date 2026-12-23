import { useMemo, useState } from 'react'
import DomainPanel from '../domain/DomainPanel'
import { Link } from 'react-router'
import {
  GROUP_MODES,
  groupInfrastructureRows,
  filterInfrastructureGroups
} from '../../utils/infrastructureMapping'

const PAGE_SIZE = 15

function Values({ values, empty = '—' }) {
  if (!values.length) return empty

  return (
    <div style={{ overflowWrap: 'anywhere' }}>
      {values.slice(0, 3).join(', ')}
      {values.length > 3 && (
        <details>
          <summary>{values.length - 3} more</summary>
          {values.slice(3).map(value => <div key={value}>{value}</div>)}
        </details>
      )}
    </div>
  )
}

function InfrastructureMapping({ rows = [], verifiedCount = 0, loading = false }) {
  const [mode, setMode] = useState('ip')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(1)

  const groups = useMemo(
    () => groupInfrastructureRows(rows, mode),
    [rows, mode]
  )
  const filtered = useMemo(
    () => filterInfrastructureGroups(groups, query),
    [groups, query]
  )
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const visible = filtered.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE)
  const hostnameCount = new Set(rows.flatMap(row => row.hostnames)).size

  return (
    <DomainPanel title="Infrastructure Mapping" accent="#84B8ED">
      <div className="domain-inner-content">
        <p className="panel-description">
          Group the selected domain and DNS-verified subdomains by IP address,
          observed BGP prefix, origin ASN set or known hosting provider.
        </p>

        <div className="info-grid">
          <div className="info-card"><span>Mapped IPs</span><strong>{rows.length}</strong></div>
          <div className="info-card"><span>Mapped Hostnames</span><strong>{hostnameCount}</strong></div>
          <div className="info-card"><span>Verified Subdomain Results</span><strong>{verifiedCount}</strong></div>
        </div>

        {loading && <p className="pending">Loading domain information...</p>}

        {!verifiedCount && (
          <div className="pending">
            <p>
              Subdomain DNS verification is required
              to include discovered subdomains in this map.
            </p>

            <Link to="../discovery">
              Go to Infrastructure Discovery →
            </Link>
          </div>
        )}

        {rows.length > 0 && (
          <>
            <div className="privacy-controls">
              <select
                aria-label="Group infrastructure by"
                value={mode}
                onChange={e => {
                  setMode(e.target.value)
                  setPage(1)
                }}
              >
                {Object.entries(GROUP_MODES).map(([value, label]) => (
                  <option value={value} key={value}>Group by {label}</option>
                ))}
              </select>
              <input
                className="subdomain-search"
                placeholder="Filter hosts, IPs, prefixes, ASNs..."
                aria-label="Filter infrastructure"
                value={query}
                onChange={e => {
                  setQuery(e.target.value)
                  setPage(1)
                }}
              />
            </div>

            <div className="dns-table-wrapper">
              <table>
                <thead>
                  <tr>
                    {mode !== 'ip' && <th>Group</th>}
                    <th>IP Address(es)</th>
                    <th>Hostnames</th>
                    <th>Address Scope</th>
                    <th>BGP Prefix</th>
                    <th>Origin ASN(s)</th>
                    <th>IPinfo Provider / ASN</th>
                    <th>Routing Status</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map(group => (
                    <tr key={group.key}>
                      {mode !== 'ip' && <td>{group.label}</td>}
                      <td className="subdomain-ip"><Values values={group.ips} /></td>
                      <td>
                        <Values values={group.hostnames} />
                        {group.partialHostnames.length > 0 && (
                          <small className="data-source">
                            Partial DNS results: {group.partialHostnames.length}
                          </small>
                        )}
                      </td>
                      <td><Values values={group.publicScopes} /></td>
                      <td><Values values={group.prefixes} /></td>
                      <td><Values values={group.originAsns} /></td>
                      <td>
                        <Values values={group.providers} />
                        <Values values={group.ipinfoAsns} />
                      </td>
                      <td><Values values={group.routingStatuses} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {filtered.length === 0 && <p className="pending">No matching groups.</p>}

            {totalPages > 1 && (
              <div className="pagination">
                <button
                  type="button"
                  className="pagination-arrow pagination-prev"
                  aria-label="Previous page"
                  disabled={currentPage === 1}
                  onClick={() => setPage(currentPage - 1)}
                />
                <span className="pagination-counter">{currentPage}/{totalPages}</span>
                <button
                  type="button"
                  className="pagination-arrow pagination-next"
                  aria-label="Next page"
                  disabled={currentPage === totalPages}
                  onClick={() => setPage(currentPage + 1)}
                />
              </div>
            )}

            <p className="data-source">{filtered.length} matching groups</p>
          </>
        )}

        <p className="data-source">
          Only collected DNS and exact-IP routing/hosting observations are shown.
          Use Check BGP to enrich a selected public IP. Unknown groups are kept
          separate; IPinfo ASN is not assumed to be a BGP origin. Wildcard-like
          DNS answers may appear and do not establish distinct services.
        </p>
      </div>
    </DomainPanel>
  )
}

export default InfrastructureMapping
