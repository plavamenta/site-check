import { PanelCheckStatus } from '../shared/AnalysisStatus'
import DocLink from '../shared/DocLink'
import AnalysisState from '../shared/AnalysisState'
import WorkspaceOverview from '../shared/WorkspaceOverview'
import { useId, useState } from 'react'
import { Link } from 'react-router'
import { ExportButtons } from '../shared/ExportButtons'
import { buildExternalHostsExport } from '../../utils/resultExport'

const PAGE_SIZE = 15

const SCRIPT_KINDS = {
  inline: 'Inline',
  external: 'Script reference',
  unsupported_reference: 'Unsupported reference'
}

const SCRIPT_TYPES = {
  classic: 'Classic',
  module: 'Module',
  other: 'Other / data'
}

const FORM_STATUSES = {
  https: 'HTTPS',
  http: 'HTTP',
  dialog: 'Dialog',
  unsupported_reference: 'Unsupported action'
}

function Count({ value }) {
  return Number.isFinite(value) ? value.toLocaleString('en-US') : '—'
}

function Status({ tone = 'neutral', children }) {
  return <span className={'client-status client-' + tone}>{children}</span>
}

function Panel({ title, accent, anchor, defaultExpanded = false, children }) {
  const [expanded, setExpanded] = useState(defaultExpanded)
  const id = useId()

  return (
    <section id={anchor} className="panel client-panel" style={{ '--client-accent': accent }}>
      <button
        type="button"
        className="client-panel-toggle"
        aria-expanded={expanded}
        aria-controls={id}
        onClick={() => setExpanded(previous => !previous)}
      >
        <span>{title}<PanelCheckStatus anchor={anchor}/></span>
        <span aria-hidden="true">{expanded ? '−' : '+'}</span>
      </button>
      <DocLink anchor={anchor} label={title} />
      <div id={id} className="client-panel-content" hidden={!expanded}>
        {children}
      </div>
    </section>
  )
}

function ResultTable({ rows, columns, emptyMessage, label }) {
  const [page, setPage] = useState(1)
  const totalPages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE))
  const currentPage = Math.min(page, totalPages)
  const start = (currentPage - 1) * PAGE_SIZE
  const visible = rows.slice(start, start + PAGE_SIZE)

  if (!rows.length) {
    return <AnalysisState>{emptyMessage}</AnalysisState>
  }

  return (
    <>
      <div className="dns-table-wrapper">
        <table className="client-table" aria-label={label}>
          <thead>
            <tr>
              {columns.map(column => (
                <th key={column.label} scope="col">{column.label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.map((row, index) => (
              <tr key={index}>
                {columns.map(column => (
                  <td key={column.label} className={column.className}>
                    {column.render(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <p className="data-source">
        Showing {start + 1}–{start + visible.length} of {rows.length} entries
      </p>
      {totalPages > 1 && (
        <div className="pagination">
          <button
            type="button"
            className="pagination-arrow pagination-prev"
            aria-label="Previous page"
            title="Previous page"
            disabled={currentPage === 1}
            onClick={() => setPage(currentPage - 1)}
          />

          <div className="pagination-counter">
            <input
              key={currentPage}
              className="page-input"
              type="text"
              inputMode="numeric"
              aria-label="Go to page"
              defaultValue={currentPage}
              onFocus={(e) => e.target.select()}
              onBlur={(e) => {
                const value = Number(e.target.value)
                const nextPage =
                  Number.isInteger(value) && e.target.value.trim()
                    ? Math.max(1, Math.min(value, totalPages))
                    : currentPage

                e.target.value = nextPage
                setPage(nextPage)
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault()
                  e.target.blur()
                }
              }}
            />
            <span>/{totalPages}</span>
          </div>

          <button
            type="button"
            className="pagination-arrow pagination-next"
            aria-label="Next page"
            title="Next page"
            disabled={currentPage === totalPages}
            onClick={() => setPage(currentPage + 1)}
          />
        </div>
      )}
    </>
  )
}

function Scope({ value }) {
  if (value === 'cross_origin') {
    return <Status tone="info">Cross-origin</Status>
  }

  if (value === 'same_origin') {
    return <Status>Same-origin</Status>
  }

  return '—'
}

function Integrity({ value }) {
  if (value === 'declared') {
    return <Status tone="info">Declared</Status>
  }

  if (value === 'not_declared') {
    return <Status tone="review">Not declared</Status>
  }

  return '—'
}

function SecurityOverview({ summary, finalProtocol, domain, target }) {
  const stats = [
    { label: 'Script tags', value: summary?.script_tags, tone: 'sitecheck-info' },
    { label: 'External hosts', value: summary?.external_hosts, tone: 'sitecheck-info' },
    { label: 'HTTP resources', value: finalProtocol === 'HTTP' ? null : summary?.mixed_content_references, tone: 'sitecheck-warning' },
    { label: 'HTTP forms', value: summary?.http_forms, tone: 'sitecheck-warning' },
    { label: 'Cross-origin resources', value: summary?.cross_origin_resource_references },
    { label: 'Library hints', value: summary?.library_hints },
    { label: 'Cross-origin iframes', value: summary?.cross_origin_iframes },
    { label: 'Tracking service hints', value: summary?.tracking_services }
  ]

  const findings = [
    ...(summary?.cross_origin_forms > 0 ? [{
      title: 'Cross-origin form actions', panel: 'client-forms',
      value: summary.cross_origin_forms, detail: 'Forms declare a destination on a different origin.',
      severity: 'Review'
    }] : []),
    ...(summary?.http_forms > 0 ? [{
      title: 'Insecure form destinations', panel: 'client-forms',
      value: summary?.http_forms,
      detail: 'HTML form actions use HTTP.',
      tone: 'sitecheck-warning',
      severity: 'Warning'
    }] : []),
    ...(summary?.mixed_content_references > 0 ? [{
      title: 'Mixed content references', panel: 'client-mixed',
      value: summary?.mixed_content_references,
      detail: 'HTTP resources are referenced in an HTTPS page.',
      tone: 'sitecheck-warning',
      severity: 'Review'
    }] : []),
    ...(summary?.cross_origin_meta_refresh > 0 ? [{
      title: 'Cross-origin meta refresh declarations', panel: 'client-redirects',
      value: summary?.cross_origin_meta_refresh,
      detail: 'HTML declares a refresh destination on another origin.',
      tone: 'sitecheck-warning',
      severity: 'Review'
    }] : []),
    ...(summary?.event_handlers > 0 ? [{
      title: 'Inline event handler attributes', panel: 'client-handlers',
      value: summary?.event_handlers,
      detail: 'HTML includes inline event handler declarations.',
      tone: 'sitecheck-info',
      severity: 'Informational'
    }] : []),
    ...(summary?.scripts_without_sri > 0 ? [{
      title: 'Script references without declared SRI', panel: 'client-scripts',
      value: summary?.scripts_without_sri,
      detail: 'An integrity attribute is not declared on these script tags.',
      tone: 'sitecheck-info',
      severity: 'Informational'
    }] : [])
  ]

  return <WorkspaceOverview tab="client-side" title="Client-Side Security Overview" target={target || domain}
    metrics={stats} findings={findings.map(item => ({ ...item, detail: item.value + ' · ' + item.detail }))}
    notice={finalProtocol === 'HTTP' ? 'Page served over HTTP. Mixed content assessment requires HTTPS.' : 'Static HTML observations only; JavaScript behavior is not evaluated.'} />
}

function ScriptsPanel({ report }) {
  const columns = [
    {
      label: 'Script / reference',
      className: 'client-url',
      render: row => row.url || SCRIPT_KINDS[row.kind] || '—'
    },
    { label: 'Type', render: row => SCRIPT_TYPES[row.script_type] || '—' },
    { label: 'Scope', render: row => <Scope value={row.scope} /> },
    { label: 'SRI', render: row => <Integrity value={row.integrity} /> }
  ]

  return (
    <Panel anchor="client-scripts" title="Scripts & Subresource Integrity" accent="#66D9C7">
      <p className="panel-description">
        Script tags declared in the HTML, including same-origin and cross-origin references.
      </p>
      <div className="client-inline-stats">
        <span>Inline tags: <strong><Count value={report.summary.inline_scripts} /></strong></span>
        <span>Script references: <strong><Count value={report.summary.external_script_references} /></strong></span>
        <span>Cross-origin: <strong><Count value={report.summary.cross_origin_scripts} /></strong></span>
      </div>
      <ResultTable
        rows={report.scripts}
        columns={columns}
        label="Script inventory"
        emptyMessage="No script tags found in the analyzed HTML."
      />
      <p className="data-source">
        This static table shows SRI declarations. Run Resource Integrity & Monitoring below to verify the declared hashes against collected script bytes.
      </p>
    </Panel>
  )
}

function HostsPanel({ report }) {
  const exportData = buildExternalHostsExport(report)
  const columns = [
    { label: 'Hostname', className: 'client-url', render: row => row.hostname },
    { label: 'References', render: row => <Count value={row.references} /> },
    {
      label: 'Resource types',
      render: row => Array.isArray(row.types) ? row.types.join(', ') : '—'
    }
  ]

  return (
    <Panel anchor="client-hosts" title="External Hosts" accent="#84B8ED">
      <p className="panel-description">
        Resource and form references grouped by hostname. A different hostname does not establish third-party ownership.
      </p>
      <ResultTable
        rows={report.external_hosts}
        columns={columns}
        label="External host inventory"
        emptyMessage="No external host references found in the analyzed HTML."
      />
      <ExportButtons name={(report.hostname || 'page') + '-external-hosts'}
        data={exportData.json} rows={exportData.csv} disabled={!report.external_hosts.length} />
    </Panel>
  )
}

function MixedContentPanel({ report }) {
  if (report.final_protocol === 'HTTP') {
    return (
      <Panel anchor="client-mixed" title="Mixed Content" accent="#F9D66D">
        <p className="pending">Not applicable: the analyzed page is served over HTTP.</p>
      </Panel>
    )
  }

  const columns = [
    { label: 'HTTP resource', className: 'client-url', render: row => row.url },
    { label: 'Element', render: row => row.tag },
    { label: 'Attribute', render: row => row.attribute },
    { label: 'Status', render: () => <Status tone="review">Review</Status> }
  ]

  return (
    <Panel anchor="client-mixed" title="Mixed Content" accent="#F9D66D">
      <p className="panel-description">
        HTTP subresource references declared on the HTTPS page. Browser behavior may differ from the static HTML.
      </p>
      <ResultTable
        rows={report.mixed_content}
        columns={columns}
        label="HTTP resource references"
        emptyMessage="No HTTP subresource references found in the analyzed HTML."
      />
    </Panel>
  )
}

function FormsPanel({ report }) {
  const columns = [
    { label: 'Form action', className: 'client-url', render: row => row.action || '—' },
    { label: 'Method', render: row => row.method || '—' },
    {
      label: 'Scope',
      render: row => <Scope value={
        row.cross_origin === true ? 'cross_origin'
          : row.cross_origin === false ? 'same_origin'
            : null
      } />
    },
    {
      label: 'Destination',
      render: row => (
        <Status tone={row.status === 'http' ? 'warning' : row.status === 'https' ? 'info' : 'neutral'}>
          {FORM_STATUSES[row.status] || 'Unknown'}
        </Status>
      )
    }
  ]

  return (
    <Panel anchor="client-forms" title="Form Security" accent="#F38C9B">
      <p className="panel-description">
        Declared form actions and submission methods. No form is submitted.
      </p>
      <p className="data-source">Cross-origin actions: {report.summary.cross_origin_forms ?? '—'}</p>
      <ResultTable
        rows={report.forms}
        columns={columns}
        label="HTML forms"
        emptyMessage="No forms found in the analyzed HTML."
      />
      <p className="data-source">
        JavaScript submissions and per-button form action overrides are not inspected.
      </p>
    </Panel>
  )
}

function InlineHandlersPanel({ report }) {
  const columns = [
    { label: 'Element', render: row => row.tag },
    { label: 'Event attribute', className: 'client-url', render: row => row.attribute },
    { label: 'Status', render: () => <Status tone="info">Declared</Status> }
  ]

  return (
    <Panel anchor="client-handlers" title="Inline Scripts & Event Handlers" accent="#C597D5">
      <div className="client-inline-stats">
        <span>Inline JS tags: <strong><Count value={report.summary.inline_js_tags} /></strong></span>
        <span>Event attributes: <strong><Count value={report.summary.event_handlers} /></strong></span>
      </div>
      <p className="panel-description">
        Classic and module inline script declarations and common event attributes.
        Their presence alone does not establish a vulnerability.
      </p>
      <ResultTable
        rows={report.event_handlers}
        columns={columns}
        label="Inline event handler attributes"
        emptyMessage="No recognized inline event attributes found in the analyzed HTML."
      />
    </Panel>
  )
}

function ClientRedirectsPanel({ report }) {
  const labels = {
    reload: 'Reload',
    redirect: 'Redirect',
    unsupported_reference: 'Unsupported target',
    unrecognized: 'Unrecognized declaration'
  }

  const columns = [
    {
      label: 'Delay (s)',
      render: row => Number.isFinite(row.delay_seconds) ? row.delay_seconds : '—'
    },
    { label: 'Declared destination', className: 'client-url', render: row => row.url || '—' },
    { label: 'Scope', render: row => <Scope value={row.scope} /> },
    {
      label: 'Type',
      render: row => (
        <Status tone={row.protocol === 'HTTP' || row.scope === 'cross_origin' ? 'review' : 'neutral'}>
          {labels[row.status] || 'Unknown'}
        </Status>
      )
    }
  ]

  return (
    <Panel anchor="client-redirects" title="Client-Side Redirects" accent="#E8AD82">
      <p className="panel-description">
        HTML meta refresh declarations. Destinations are reported, not followed; JavaScript redirects are not evaluated.
      </p>
      <ResultTable
        rows={report.meta_refresh}
        columns={columns}
        label="HTML meta refresh declarations"
        emptyMessage="No meta refresh declarations found in the analyzed HTML."
      />
    </Panel>
  )
}

function ReferenceInventories({ report }) {
  const panels = [
    { key: 'dependencies', title: 'Third-Party Dependency Inventory', accent: '#66D9C7',
      note: 'Cross-origin resources declared in HTML; not proof of third-party ownership or successful loading.',
      columns: [
        ['Resource', 'url'], ['Element', 'tag'], ['Attribute', 'attribute'], ['References', 'references'],
        ['SRI', row => <Integrity value={row.integrity} />]
      ] },
    { key: 'libraries', title: 'JavaScript Libraries & Versions', accent: '#84B8ED',
      note: 'Filename and known CDN path hints only. Versions and library contents are not verified.',
      columns: [['Library', 'name'], ['Version hint', 'version_hint'], ['URL evidence', 'url'], ['Scope', row => <Scope value={row.scope} />]] },
    { key: 'iframes', title: 'Iframe Analysis', accent: '#C597D5',
      note: 'Static frame declarations; nested pages and srcdoc content are not loaded or analyzed.',
      columns: [['Source', row => row.url || row.kind], ['Scope', row => <Scope value={row.scope} />],
        ['Sandbox', row => row.sandbox_declared ? row.sandbox_tokens.join(', ') || 'Restricted (empty sandbox)' : 'Not declared'],
        ['Permissions policy', row => row.permissions_declared ? 'Declared' : 'Not declared'],
        ['Referrer policy', 'referrer_policy'], ['Loading', 'loading']] },
    { key: 'tracking', title: 'Tracking & Analytics', accent: '#E8AD82',
      note: 'Known service host references only; actual tracking, consent and runtime activity are not verified.',
      columns: [['Possible service', 'service'], ['Reference', 'url'], ['Element', 'tag'], ['Count', 'references']] },
    { key: 'websockets', title: 'WebSocket References', accent: '#F9D66D',
      note: 'Literal inline JavaScript endpoints, defanged and redacted. No connection is made.',
      columns: [['Endpoint', 'value'], ['Address category', 'address_scope'], ['References', 'references']] },
  ]
  return <>
    {panels.map(panel => {
      const rows = report[panel.key]
      return <Panel key={panel.key} anchor={'client-' + panel.key} title={panel.title} accent={panel.accent}>
        <p className="data-source">{panel.note}</p>
        {Array.isArray(rows) ? <>
          <ResultTable rows={rows} label={panel.title} emptyMessage="No matching declarations in the analyzed HTML."
            columns={panel.columns.map(([label, field]) => ({ label, className: typeof field === 'string' && ['url', 'value'].includes(field) ? 'client-url' : undefined,
              render: typeof field === 'function' ? field : row => row[field] ?? '—' }))} />
          <ExportButtons name={report.hostname + '-' + panel.key}
            data={{ target: report.page_url, checked_at: report.api?.checked_at, partial: report.truncated, entries: rows }}
            rows={rows.length ? [Object.keys(rows[0]), ...rows.map(row => Object.keys(rows[0]).map(key => row[key]))] : []} disabled={!rows.length} />
        </> : <AnalysisState>Run a fresh HTML analysis to collect these observations.</AnalysisState>}
        {panel.key === 'websockets' && <Link to="../threat-hunting" relative="path" state={{ initialTargetURL: report.target_url }}>Inspect collected JavaScript in Script Threat Hunting</Link>}
      </Panel>
    })}
  </>
}

export default function ClientSideResults({ report, domain }) {

  return (
    <>
      <SecurityOverview summary={report?.summary} finalProtocol={report?.final_protocol} domain={domain} target={report?.api?.target || report?.target_url} />
      <div id="client-results">{report?.summary && <>
      <ScriptsPanel report={report} />
      <HostsPanel report={report} />
      <ReferenceInventories report={report} />
      <MixedContentPanel report={report} />
      <FormsPanel report={report} />
      <InlineHandlersPanel report={report} />
      <ClientRedirectsPanel report={report} />
      </>}</div>
    </>
  )
}
