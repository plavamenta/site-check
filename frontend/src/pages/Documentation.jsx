import { useEffect, useState } from 'react'
import { useLocation, useNavigate, useParams } from 'react-router'
import WorkspaceWindow from '../components/shared/WorkspaceWindow'
import StatusMark from '../components/shared/StatusMark'
import { DOC_PAGES, findDocPage, docMatches } from '../utils/documentation'
import { TAB_ACCENTS } from '../utils/overviewAccents'
import { STATUS_LABELS } from '../utils/analysisStatus'

const meanings = [
  ['observed', 'Analysis successfully completed'], ['partial', 'Only part of the evidence is available'],
  ['started', 'Some checks or targets have run and the rest have not; shown as "Started X of N" for a section'],
  ['no_data', 'No matching data returned'], ['unavailable', 'Source or check unavailable'],
  ['blocked', 'Request blocked or refused'], ['rate_limited', 'Provider or API quota reached'],
  ['error', 'Analysis failed'], ['checking', 'Analysis in progress'], ['not_checked', 'Analysis not started']
]
export default function Documentation() {
  const { domain } = useParams()
  const { hash, state, pathname } = useLocation()
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const anchor = hash.replace(/^#doc-/, '')
  const current = findDocPage(anchor)
  const index = DOC_PAGES.indexOf(current)
  const matches = query.trim() ? docMatches(query) : []
  function go(id) {
    navigate('/scan/' + encodeURIComponent(domain) + '/documentation#doc-' + id, { state })
    setQuery('')
  }
  useEffect(() => {
    if (!pathname.endsWith('/documentation')) return
    const timer = setTimeout(() => {
      // Opening the tab keeps the title and search in view; only a link to a
      // section scrolls to it. A new chapter scrolls only if its start is above.
      if (!anchor) return window.scrollTo(0, 0)
      const section = document.getElementById('doc-' + anchor)
      const chapter = document.getElementById('documentation-page')
      if (section) section.scrollIntoView({ block: 'start' })
      else if (chapter?.getBoundingClientRect().top < 0) chapter.scrollIntoView({ block: 'start' })
    }, 50)
    return () => clearTimeout(timer)
  }, [anchor, pathname])
  const accent = TAB_ACCENTS[current.id.replace(/-extra$/, '')] || (current.id === 'report' ? '#F9D66D' : '#66D9C7')
  return <div className="documentation-page" style={{ '--doc-accent': accent }}>
    <WorkspaceWindow label="DOCUMENTATION">
      <div className="workspace-heading-row"><h1>Documentation</h1><span className="data-source">{index + 1} / {DOC_PAGES.length}</span></div>
      <div className="documentation-controls">
        <label><span>Chapter</span><select value={current.id} onChange={e => go(e.target.value)}>{DOC_PAGES.map(page => <option key={page.id} value={page.id}>{page.title}</option>)}</select></label>
        <label><span>Search documentation</span><input type="search" value={query} onChange={e => setQuery(e.target.value)} placeholder="e.g. TLS, YARA, DNS…" /></label>
      </div>
      {query.trim() && <div className="doc-search-results">
        <p className="data-source">{matches.length} matching sections</p>
        {matches.map(({ page, entry }) => <button type="button" className="workspace-text-button doc-search-result" key={entry.id} onClick={() => go(entry.id)}><strong>{entry.title}</strong><small>{page.title}</small></button>)}
      </div>}
    </WorkspaceWindow>
    <WorkspaceWindow label={current.title.toUpperCase()} className="documentation-sheet">
      <article id="documentation-page">
        <div className="workspace-heading-row"><h2>{current.title}</h2><span className="data-source">Page {index + 1}</span></div>
        {current.entries.map(entry => <section className="doc-entry" id={'doc-' + entry.id} key={entry.id}>
          <h3>{entry.title}</h3>
          <p>{entry.purpose}</p>
          <dl className="doc-explanations"><div><dt>Methodology</dt><dd>{entry.method}</dd></div><div><dt>Interpretation &amp; limitations</dt><dd>{entry.interpretation}</dd></div></dl>
          {entry.sources.length > 0 && <p className="doc-sources">Data sources & references: {entry.sources.map(s => <a href={s.url} key={s.url} target="_blank" rel="noreferrer noopener">{s.label}</a>)}</p>}
          {entry.id === 'analysis-status' && <div className="sitecheck-compact-table"><table><thead><tr><th>Status</th><th>Meaning</th></tr></thead><tbody>{meanings.map(([status, meaning]) => <tr key={status}><td><StatusMark status={status}/></td><td>{meaning}</td></tr>)}</tbody></table><p className="data-source">{STATUS_LABELS.not_available}: feature not implemented. <StatusMark status="partial" cached/> illustrates independent cache metadata.</p></div>}
        </section>)}
      </article>
      <nav className="doc-pagination" aria-label="Documentation pages">
        <button type="button" onClick={() => go(DOC_PAGES[index - 1].id)} disabled={index === 0}>← Previous</button>
        <span>{index + 1} / {DOC_PAGES.length}</span>
        <button type="button" onClick={() => go(DOC_PAGES[index + 1].id)} disabled={index === DOC_PAGES.length - 1}>Next →</button>
      </nav>
    </WorkspaceWindow>
  </div>
}
