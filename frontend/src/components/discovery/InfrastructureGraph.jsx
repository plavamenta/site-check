import { useEffect, useMemo, useRef, useState } from 'react'
import { loadDiscoveryInventory } from '../../api/subdomains'
import { DEFAULT_DISCOVERY_FILTER, HOST_TYPES, EVIDENCE_LABELS, cleanFilter, compareDiscoverySnapshots, discoveryGraphRows, filterGraphRows, infrastructureGraph, snapshotFromInventory } from '../../utils/discoveryResearch'
import { formatDateTime } from '../../utils/formatters'
import OpenAnalysisLink from '../shared/OpenAnalysisLink'
import ErrorNotice from '../shared/ErrorNotice'
import { HistoryPagination } from '../domain/HistoryControls'

const time = value => formatDateTime(value,{utc:true,compact:true,fallback:'—'})
const PAGE_SIZE=8
const COLORS={scope:'#66D9C7',apex:'#66D9C7',host:'#B2A0E8',ip:'#84B8ED',cname:'#E8BB7D',provider:'#F2D479',asn:'#91C995'}
const columns=[['scope'],['apex','host'],['ip','cname'],['provider','asn']]
function short(value,max=25) { return value.length>max?value.slice(0,max-1)+'…':value }
function GraphCanvas({graph,selected,onSelect}) {
  const layouts=new Map()
  const count=Math.max(...columns.map(kinds=>graph.nodes.filter(n=>kinds.includes(n.kind)).length),1)
  const height=Math.max(250,count*50+28)
  for(const [column,kinds] of columns.entries()) {
    const nodes=graph.nodes.filter(n=>kinds.includes(n.kind))
    for(const [i,node] of nodes.entries()) layouts.set(node.id,{x:18+column*220,y:(height/(nodes.length+1))*(i+1)})
  }
  return <div className="research-graph-scroll" tabIndex={0} aria-label="Scrollable infrastructure graph">
    <svg viewBox={'0 0 900 '+height} width="900" height={height} role="group" aria-label="Infrastructure graph">
      {graph.edges.map(e=>{
        const a=layouts.get(e.from),b=layouts.get(e.to)
        if(!a||!b)return null
        return <path key={e.from+e.to+e.kind} d={`M ${a.x+204} ${a.y} C ${a.x+218} ${a.y}, ${b.x-14} ${b.y}, ${b.x} ${b.y}`} fill="none" stroke={e.kind.startsWith('Scope')?'#666a76':'#80a6bb'} strokeWidth="1.4" strokeDasharray={e.kind.startsWith('Scope')?'4 4':undefined}><title>{e.kind}</title></path>
      })}
      {graph.nodes.map(n=>{
        const pos=layouts.get(n.id)
        const tone=n.kind==='host'&&n.data?.evidence==='verified'?'#91C995':n.kind==='host'&&n.data?.evidence==='ct-only'?'#E8BB7D':COLORS[n.kind]
        return <g key={n.id} role="button" tabIndex={0} aria-label={n.kind+': '+n.label} aria-pressed={selected===n.id} onClick={()=>onSelect(n.id)} onKeyDown={e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();onSelect(n.id)}}} className="research-graph-node">
          <title>{n.kind}: {n.label}</title>
          <rect x={pos.x} y={pos.y-19} width="204" height="38" rx="2" fill={selected===n.id?'#343944':'#242730'} stroke={tone} strokeWidth={selected===n.id?2.5:1}/>
          <text x={pos.x+9} y={pos.y-3} fontSize="9" fill={tone}>{n.kind==='host'?short(n.data.type.toUpperCase()+' · '+(n.data.evidence==='verified'?'DNS VERIFIED':n.data.evidence==='ct-only'?'CT ONLY':n.data.evidence==='cname-observed'?'CNAME OBSERVED':n.data.evidence==='not-resolved'?'NOT RESOLVED':n.data.evidence==='inconclusive'?'INCONCLUSIVE':'UNVERIFIED'),35):n.kind.toUpperCase()}</text>
          <text x={pos.x+9} y={pos.y+11} fontSize="11" fill="#eeeae3">{short(n.label)}</text>
        </g>
      })}
    </svg>
  </div>
}
function MarkButton({name,marked,onMark}) {
  return <button type="button" className="research-mark" aria-pressed={marked.includes(name)} onClick={()=>onMark(name)} aria-label={(marked.includes(name)?'Unmark ':'Mark ')+name}>{marked.includes(name)?'★ Marked':'☆ Mark host'}</button>
}
function NodeDetails({node,scope,marked,onMark}) {
  if(!node)return <p className="research-empty">Select a node to inspect its evidence.</p>
  const d=node.data
  return <div className="research-node-detail">
    <div><small className="data-source">{node.kind.toUpperCase()}</small><h4>{node.label}</h4></div>
    {node.kind==='host' && <><div className="research-actions"><span className={'dns-status-badge '+(d.evidence==='verified'?'dns-resolved':'dns-unverified')}>{EVIDENCE_LABELS[d.evidence]}</span><span className="dns-status-badge dns-unverified">{d.type}</span><MarkButton name={d.hostname} marked={marked} onMark={onMark}/><OpenAnalysisLink hostname={d.hostname}/></div>
      <dl><dt>Discovery sources</dt><dd>{d.providers.join(' · ')||'Collected / manual evidence'}</dd><dt>DNS checked</dt><dd>{time(d.dns?.verified_at||d.dns?.checked_at)}</dd><dt>All IPv4 / IPv6</dt><dd>{[...(d.dns?.ipv4||[]),...(d.dns?.ipv6||[])].join(' · ')||'Not observed'}</dd><dt>CNAME inspection</dt><dd>{d.cname?.status?.replaceAll('_',' ')||'Not checked'} · {time(d.cname?.checked_at)}</dd><dt>All CNAME hops</dt><dd>{d.cname?.cname_chain?.map(h=>h.hostname+' → '+h.target).join(' · ')||'None collected'}</dd></dl></>}
    {['scope','apex'].includes(node.kind) && <><p className="data-source">Observed addresses: {[...new Set([...(d?.ipv4||[]),...(d?.ipv6||[]),...(d?.public_addresses||[])])].join(' · ')||'Not collected'}</p><OpenAnalysisLink hostname={scope}/></>}
    {node.kind==='ip' && <dl><dt>Address classification</dt><dd>{d?.addressScope||'Not classified'}</dd><dt>Associated names</dt><dd>{d?.hostnames?.join(' · ')||'Unknown'}</dd><dt>Hosting provider</dt><dd>{d?.provider||d?.hostingStatus||'Not checked'}</dd><dt>ASN / prefix</dt><dd>{d?.originAsns?.join(' · ')||d?.ipinfoASN||'Not checked'} · {d?.bgpPrefix||'—'}</dd></dl>}
    {['asn','provider','cname'].includes(node.kind)&&<p className="data-source">Collected association only. This does not establish ownership, active service or exploitability.</p>}
  </div>
}
function SnapshotComparison({snapshots,marked,onMark}) {
  const [older,setOlder]=useState('')
  const [newer,setNewer]=useState('')
  const [mode,setMode]=useState('added')
  const [page,setPage]=useState(1)
  const before=snapshots.find(s=>s.id===older)||snapshots.at(-2)
  const after=snapshots.find(s=>s.id===newer)||snapshots.at(-1)
  const difference=snapshots.length>=2?compareDiscoverySnapshots(before,after):null
  const rows=difference?.[mode]||[]
  const pages=Math.max(1,Math.ceil(rows.length/15)), p=Math.min(page,pages)
  if(snapshots.length<2)return <p className="research-empty">Save a result, refresh discovery in Discovered Subdomains, then save the next result to compare.</p>
  return <>
    <div className="research-actions"><label>Earlier result <select value={before?.id||''} onChange={e=>{setOlder(e.target.value);setPage(1)}}>{snapshots.map(s=><option value={s.id} key={s.id}>{time(s.at)} · {s.hosts.length} names</option>)}</select></label><label>Later result <select value={after?.id||''} onChange={e=>{setNewer(e.target.value);setPage(1)}}>{snapshots.map(s=><option value={s.id} key={s.id}>{time(s.at)} · {s.hosts.length} names</option>)}</select></label></div>
    {!difference?<p className="research-empty">Select two distinct results in chronological order.</p>:<>
      <div className="research-metrics">
        <button type="button" aria-pressed={mode==='added'} onClick={()=>{setMode('added');setPage(1)}}><span>Newly observed</span><strong>{difference.added.length}</strong></button>
        <button type="button" aria-pressed={mode==='removed'} onClick={()=>{setMode('removed');setPage(1)}}><span>Not seen in later result</span><strong>{difference.removed.length}</strong></button>
        <div><span>In both results</span><strong>{difference.unchanged}</strong></div>
      </div>
      <p className="data-source">{difference.partial?'One or both results are partial/truncated. ':''}Differences reflect passive discovery coverage, not confirmed hostname creation or deletion.</p>
      {rows.length?<div className="dns-table-wrapper"><table><thead><tr><th>Hostname</th><th>Sources in {mode==='added'?'later':'earlier'} result</th><th>Actions</th></tr></thead><tbody>{rows.slice((p-1)*15,p*15).map(row=><tr key={row.name}><td>{row.name}</td><td>{row.providers.join(' · ')||'—'}</td><td><div className="research-actions"><MarkButton name={row.name} marked={marked} onMark={onMark}/><OpenAnalysisLink hostname={row.name}/></div></td></tr>)}</tbody></table></div>:<p className="research-empty">No {mode==='added'?'newly observed':'missing'} names in the selected results.</p>}
      <HistoryPagination page={p} total={pages} setPage={setPage}/>
    </>}
  </>
}
export default function InfrastructureGraph({scope,report,rootData,inventory,research,onMark}) {
  const {snapshots,marked,filters}=research.data
  const [filter,setFilter]=useState(DEFAULT_DISCOVERY_FILTER)
  const [source,setSource]=useState('current')
  const [page,setPage]=useState(1)
  const [selected,setSelected]=useState(null)
  const [name,setName]=useState('')
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const controller=useRef(null)
  useEffect(()=>()=>controller.current?.abort(),[])
  const currentSaved=snapshots.find(s=>s.id===report?.snapshot_id)
  const chosen=source==='current'?currentSaved:snapshots.find(s=>s.id===source)
  const rows=useMemo(()=>discoveryGraphRows(scope,chosen,report,inventory,marked),[scope,chosen,report,inventory,marked])
  const matching=useMemo(()=>filterGraphRows(rows,filter,marked),[rows,filter,marked])
  const pages=Math.max(1,Math.ceil(matching.length/PAGE_SIZE)), p=Math.min(page,pages)
  const visible=matching.slice((p-1)*PAGE_SIZE,p*PAGE_SIZE)
  const graph=infrastructureGraph(scope,visible,rootData,inventory)
  const detail=graph.nodes.find(n=>n.id===selected)
  function change(patch){setFilter(previous=>cleanFilter({...previous,...patch}));setPage(1);setSelected(null)}
  async function capture(){
    if(controller.current||!report?.snapshot_id||currentSaved||snapshots.length>=5)return
    const abort=new AbortController();controller.current=abort;setBusy(true);setError('')
    try{
      const loaded=await loadDiscoveryInventory(scope,{snapshotId:report.snapshot_id,signal:abort.signal})
      if(!abort.signal.aborted){
        const snapshot=snapshotFromInventory(scope,report,loaded)
        research.save(previous=>({...previous,snapshots:[...previous.snapshots,snapshot]}));setSource('current');setPage(1)
      }
    }catch(err){if(!abort.signal.aborted)setError(err.message)}
    finally{if(controller.current===abort){controller.current=null;if(!abort.signal.aborted)setBusy(false)}}
  }
  function saveFilter(event){event.preventDefault();const key=name.trim().slice(0,60);if(!key)return
    const next=filters.filter(f=>f.name!==key)
    if(next.length>=10){setError('Delete a saved filter before creating another.');return}
    research.save({...research.data,filters:[...next,{name:key,filter}]});setName('');setError('')
  }
  return <div className="domain-inner-content research-panel">
    <p className="panel-description">Explore scope membership and collected DNS, CNAME, IP, hosting and ASN links. No new target checks run when selecting nodes.</p>
    <div className="research-actions">
      <button type="button" disabled={busy||!report?.snapshot_id||Boolean(currentSaved)||snapshots.length>=5} onClick={capture}>{busy?'Saving retained snapshot…':currentSaved?'Current result saved':'Save complete Subfinder result'}</button>
      {busy&&<button type="button" onClick={()=>{controller.current?.abort();controller.current=null;setBusy(false)}}>Cancel</button>}
      <span className="data-source">{snapshots.length}/5 saved results in this browser</span>
    </div>
    {error&&<ErrorNotice message={error}/>}
    {research.storageError&&<ErrorNotice message="Browser storage is full or unavailable. Updates are available in this view only."/>}
    <p className="data-source">Saving reads all retained cached pages, without running Subfinder again. Save before refreshing: expired snapshots cannot be recovered. Marked hosts, saved filters and snapshots are scoped to this domain and stored locally.</p>
    <div className="research-actions">
      <label>Graph source <select disabled={busy} value={source} onChange={e=>{setSource(e.target.value);setPage(1);setSelected(null)}}><option value="current">Current result {currentSaved?'(full saved snapshot)':'(loaded page + collected evidence)'}</option>{snapshots.map(s=><option value={s.id} key={s.id}>{time(s.at)} · {s.hosts.length} names</option>)}</select></label>
      <label>Search <input value={filter.query} aria-label="Filter graph hostnames" placeholder="Hostname, IP or provider" onChange={e=>change({query:e.target.value})}/></label>
      <label>Host type <select value={filter.type} onChange={e=>change({type:e.target.value})}><option value="all">All types</option>{HOST_TYPES.map(t=><option key={t}>{t}</option>)}</select></label>
      <label>Evidence <select value={filter.evidence} onChange={e=>change({evidence:e.target.value})}><option value="all">All evidence</option>{Object.entries(EVIDENCE_LABELS).map(([key,label])=><option key={key} value={key}>{label}</option>)}<option value="marked">Marked hosts</option></select></label>
      <label><input type="checkbox" checked={filter.group} onChange={e=>change({group:e.target.checked})}/> Group by host type</label>
      <label><input type="checkbox" checked={filter.hideDynamic} onChange={e=>change({hideDynamic:e.target.checked})}/> Hide dynamic names</label>
    </div>
    <form className="research-actions" onSubmit={saveFilter}><input aria-label="Saved filter name" placeholder="Name this filter" maxLength={60} value={name} onChange={e=>setName(e.target.value)}/><button disabled={!name.trim()||busy} type="submit">Save filter</button></form>
    {filters.length>0&&<div className="research-filter-list">{filters.map(f=><span key={f.name}><button type="button" onClick={()=>change(f.filter)}>{f.name}</button><button type="button" disabled={busy} aria-label={'Delete filter '+f.name} onClick={()=>research.save({...research.data,filters:filters.filter(item=>item.name!==f.name)})}>×</button></span>)}</div>}
    <div className="research-actions research-type-groups">{HOST_TYPES.map(type=>({type,count:rows.filter(row=>row.type===type).length})).filter(item=>item.count).map(({type,count})=><button key={type} type="button" aria-pressed={filter.type===type} onClick={()=>change({type:filter.type===type?'all':type})}>{type} · {count}</button>)}</div>
    <div className="research-legend">{Object.entries(COLORS).map(([kind,color])=><span key={kind}><i style={{background:color}}/>{kind}</span>)}<span><i style={{background:'#91C995'}}/>DNS verified host</span><span><i style={{background:'#E8BB7D'}}/>CT-only host</span><span>Dashed: scope association</span><span className="research-scroll-hint">Scroll graph horizontally to see all nodes.</span></div>
    <p className="data-source">{matching.length} matching hosts · {visible.length} displayed per graph page. {chosen?'Saved result plus separately collected evidence.':'Current loaded page plus collected evidence.'} Links show up to 3 IPs and 2 direct CNAME targets per host; select a node for all details. Older snapshot names may be shown alongside more recent DNS evidence.</p>
    <GraphCanvas graph={graph} selected={selected} onSelect={setSelected}/>
    <NodeDetails node={detail} scope={scope} marked={marked} onMark={onMark}/>
    <HistoryPagination page={p} total={pages} setPage={n=>{setPage(n);setSelected(null)}}/>
    {visible.length>0&&<div className="dns-table-wrapper research-host-list"><table><thead><tr><th>Host / type</th><th>Evidence</th><th>Source / membership</th><th>Actions</th></tr></thead><tbody>{visible.map(row=><tr key={row.hostname}><td><button className="workspace-text-button" type="button" onClick={()=>setSelected('host:'+row.hostname)}>{row.hostname}</button><small className="data-source">{row.type}</small></td><td>{EVIDENCE_LABELS[row.evidence]}</td><td>{row.inSnapshot?'In shown result':'Collected separately'}<small className="data-source">{row.providers.join(' · ')||'Manual / DNS evidence'}</small></td><td><MarkButton name={row.hostname} marked={marked} onMark={onMark}/></td></tr>)}</tbody></table></div>}
    <h4>Compare Subfinder results</h4>
    <SnapshotComparison snapshots={snapshots} marked={marked} onMark={onMark}/>
    {snapshots.length>0&&<details><summary>Manage saved snapshots</summary><ul className="research-saved">{snapshots.map(s=><li key={s.id}><span>{time(s.at)} · {s.hosts.length} retained names{s.partial?' · partial':''}</span><button type="button" disabled={busy} onClick={()=>{research.save({...research.data,snapshots:snapshots.filter(item=>item.id!==s.id)});if(source===s.id)setSource('current')}}>Delete</button></li>)}</ul></details>}
    <details><summary>Manage local research data</summary><p className="data-source">Clear all saved snapshots, marked hosts and filters for this scope. This does not affect backend evidence.</p><button type="button" disabled={busy} onClick={()=>{research.clear();setSource('current');setPage(1);setSelected(null)}}>Clear local discovery research</button></details>
    <p className="data-source">CT-only means all reported sources are recognized Certificate Transparency providers and the name has no DNS result. Host type labels are naming heuristics, not evidence of exposed services. DNS may include wildcard responses.</p>
  </div>
}
