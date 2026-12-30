import { useState } from 'react'
import { useLocalResearch } from '../../hooks/useLocalResearch'
import { cleanDomainObservations, domainObservation, domainTimeline } from '../../utils/domainTimeline'
import { formatDateTime } from '../../utils/formatters'
import { HistoryPagination } from './HistoryControls'
import ErrorNotice from '../shared/ErrorNotice'
import APIOutcomeNotice from '../shared/APIOutcomeNotice'

const stamp = date => formatDateTime(date, { utc: true, compact: true, fallback: '—' })
export default function DomainTimeline({ domain, domainData, dnsState, ctState }) {
  const history = useLocalResearch('domain-history', domain, { observations: [] }, data => cleanDomainObservations(data, domain))
  const [filter,setFilter] = useState('all')
  const [page,setPage] = useState(1)
  const current = domainObservation(domain, domainData)
  const stored = history.data.observations
  const saved = current && stored.some(o => o.at === current.at)
  const observations = cleanDomainObservations({ observations: [...stored, ...(current ? [current] : [])] }, domain).observations
  const events = domainTimeline(domain, dnsState.report, ctState.report, observations)
  const matching = events.filter(e => filter === 'all' || e.kind === filter)
  const pages = Math.max(1, Math.ceil(matching.length/10))
  const currentPage = Math.min(page,pages)
  return <div className="domain-inner-content research-panel">
    <p className="panel-description">Follow observed IP addresses, certificate issuers and infrastructure changes without reading each history table. Provider dates are observations, not exact migration dates.</p>
    <div className="research-actions">
      <button type="button" disabled={dnsState.pending} onClick={() => dnsState.lookup(Boolean(dnsState.report))}>{dnsState.pending ? 'Loading DNS history…' : dnsState.report ? 'Refresh DNS history' : 'Load DNS history'}</button>
      <button type="button" disabled={ctState.pending} onClick={() => ctState.lookup(Boolean(ctState.report))}>{ctState.pending ? 'Loading CT history…' : ctState.report ? 'Refresh CT history' : 'Load CT history'}</button>
      <button type="button" disabled={!current || saved} onClick={() => history.save({ observations: [...stored,current] })}>{saved ? 'Current observation saved' : 'Save current observation'}</button>
    </div>
    <p className="data-source">{stored.length}/10 saved observations in this browser · save the current domain result before leaving, then revisit or reload later to compare. Comparisons require comparable data; missing enrichment does not imply a change.</p>
    {history.storageError && <ErrorNotice message="Browser storage is unavailable or full. Changes remain in this view only."/>}
    {[dnsState.error,ctState.error,dnsState.report?.api?.error?.message,ctState.report?.api?.error?.message].filter(Boolean).map((message,i)=><ErrorNotice key={i} message={message}/>)}
    <APIOutcomeNotice report={dnsState.report}/><APIOutcomeNotice report={ctState.report}/>
    {(dnsState.report?.potentially_truncated || ctState.report?.truncated) && <p className="data-source">Provider history coverage is bounded; earlier observations may be missing.</p>}
    <div className="research-metrics research-timeline-metrics">
      {[['IP observations / changes','dns'],['Certificate issuer changes','ct'],['Infrastructure changes','infrastructure']].map(([label,kind])=><button type="button" key={kind} aria-pressed={filter===kind} onClick={()=>{setFilter(filter===kind?'all':kind);setPage(1)}}><span>{label}</span><strong>{(kind==='dns'&&!dnsState.report||kind==='ct'&&!ctState.report||kind==='infrastructure')&&observations.length<2?'—':events.filter(e=>e.kind===kind).length}</strong></button>)}
    </div>
    <div className="research-actions"><label>Event type <select value={filter} onChange={e=>{setFilter(e.target.value);setPage(1)}}><option value="all">All events</option><option value="dns">IP addresses</option><option value="ct">Certificate issuers</option><option value="infrastructure">Hosting &amp; infrastructure</option></select></label></div>
    {!matching.length ? <p className="research-empty">{events.length ? 'No events match this filter.' : 'Load provider history or save observations over time. No comparable changes have been collected yet.'}</p> :
      <ol className="research-timeline">{matching.slice((currentPage-1)*10,currentPage*10).map(event=><li key={event.id} data-kind={event.kind}>
        <div className="research-event-meta"><time>{event.since ? stamp(event.since)+' → ' : ''}{stamp(event.at)}</time><span>{event.source}</span></div>
        <strong>{event.title}</strong>
        <div className="research-change">{event.before && <div><small>Previous</small><span>{event.before.join(' · ') || 'None observed'}</span></div>}<div><small>{event.before ? 'Later' : 'Observed'}</small><span>{event.after.join(' · ') || 'None observed'}</span></div></div>
        <p className="data-source">{event.note}</p>
      </li>)}</ol>}
    <HistoryPagination page={currentPage} total={pages} setPage={setPage}/>
    {stored.length>0 && <details><summary>Saved observations ({stored.length})</summary><ul className="research-saved">{stored.map(o=><li key={o.at}><span>{stamp(o.at)}</span><button type="button" onClick={()=>history.save({observations:stored.filter(item=>item.at!==o.at)})}>Delete</button></li>)}</ul><button type="button" onClick={history.clear}>Clear saved domain history</button></details>}
  </div>
}
