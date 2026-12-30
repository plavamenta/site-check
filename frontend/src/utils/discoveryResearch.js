import { buildHostInventory, getHostnameLabels, inScope, normalizeHostname } from './hostInventory.js'
import { normalizeIP, buildInfrastructureRows } from './infrastructureMapping.js'

export const HOST_TYPES = ['Mail','VPN','Admin','API','Staging','Development','Testing','Internal','Other']
const list = value => Array.isArray(value) ? value : []
const dateOK = value => typeof value === 'string' && Number.isFinite(Date.parse(value))
const safeName = (name, scope) => name === normalizeHostname(name) && name !== scope && inScope(name,scope)
const CT_PROVIDERS = new Set(['crtsh','crtname','certspotter','shodanct','googlect','ctsearch','censysct'])
const statuses = ['all','verified','ct-only','cname-observed','passive','not-resolved','inconclusive','marked']
export const DEFAULT_DISCOVERY_FILTER = { query: '', type: 'all', evidence: 'all', group: true, hideDynamic: false }
export function hostType(name, scope) {
  return HOST_TYPES.find(type => getHostnameLabels(name, scope).includes(type)) || 'Other'
}
export function hostEvidence(row) {
  if (row.dns?.status === 'Resolved' && [...list(row.dns.ipv4),...list(row.dns.ipv6)].some(normalizeIP)) return 'verified'
  if (row.dns && ['NXDOMAIN','No A/AAAA'].includes(row.dns.status)) return 'not-resolved'
  if (row.dns) return 'inconclusive'
  if (list(row.cname?.cname_chain).some(hop=>hop?.hostname&&hop?.target)) return 'cname-observed'
  const providers = list(row.providers)
  return providers.length && providers.every(source => CT_PROVIDERS.has(source.toLowerCase())) ? 'ct-only' : 'passive'
}
export const EVIDENCE_LABELS = { verified: 'DNS verified', 'ct-only': 'CT only · unverified', 'cname-observed': 'CNAME observed · A/AAAA unchecked', passive: 'Not DNS verified', 'not-resolved': 'DNS not resolved', inconclusive: 'DNS inconclusive' }
export function cleanFilter(value) {
  return { query: typeof value?.query === 'string' ? value.query.slice(0,253) : '',
    type: HOST_TYPES.includes(value?.type) ? value.type : 'all',
    evidence: statuses.includes(value?.evidence) ? value.evidence : 'all', group: value?.group !== false, hideDynamic: value?.hideDynamic === true }
}
export function snapshotFromInventory(scope, report, loaded) {
  if (!report || report.domain !== scope || !/^[a-f0-9]{32}$/.test(report.snapshot_id || '') || !dateOK(report.api?.checked_at) ||
      !['ok','partial','no_data'].includes(report.api.status) || !loaded || loaded.names.length !== report.retained_count ||
      new Set(loaded.names).size !== loaded.names.length || loaded.names.some(name=>!safeName(name,scope))) throw new Error('The full retained discovery snapshot is required. Refresh discovery and retry.')
  return { id:report.snapshot_id, scope, at:report.api.checked_at, partial:report.api.status==='partial'||report.truncated===true, total:report.total_found,
    hosts:loaded.names.map(name=>({ name, providers:list(loaded.details[name]).filter(p=>typeof p==='string') })) }
}
export function cleanDiscoveryResearch(data, scope) {
  const snapshots = list(data?.snapshots).filter(s=>s?.scope===scope && /^[a-f0-9]{32}$/.test(s.id||'') && dateOK(s.at) &&
    Number.isInteger(s.total) && s.total>=0 && Array.isArray(s.hosts) && s.hosts.length<=50000 && s.total>=s.hosts.length &&
    s.hosts.every(h=>safeName(h?.name,scope)&&Array.isArray(h.providers)&&h.providers.every(p=>typeof p==='string')) &&
    new Set(s.hosts.map(h=>h.name)).size===s.hosts.length)
  return { snapshots:[...new Map(snapshots.map(s=>[s.id,s])).values()].sort((a,b)=>Date.parse(a.at)-Date.parse(b.at)).slice(-5),
    marked:[...new Set(list(data?.marked).filter(name=>safeName(name,scope)))].slice(0,10000),
    filters:list(data?.filters).filter(f=>typeof f?.name==='string' && f.name.trim()).slice(0,10).map(f=>({name:f.name.slice(0,60), filter:cleanFilter(f.filter)})) }
}
export function compareDiscoverySnapshots(before, after) {
  if (!before || !after || before.scope!==after.scope || before.id===after.id || Date.parse(before.at)>Date.parse(after.at)) return null
  const old = new Map(before.hosts.map(h=>[h.name,h])), newer = new Map(after.hosts.map(h=>[h.name,h]))
  return { added:after.hosts.filter(h=>!old.has(h.name)), removed:before.hosts.filter(h=>!newer.has(h.name)),
    unchanged:after.hosts.filter(h=>old.has(h.name)).length, partial:before.partial||after.partial }
}
export function discoveryGraphRows(scope, snapshot, currentPage, inventory, marked = []) {
  const hosts = snapshot ? snapshot.hosts : list(currentPage?.subdomains).map(name=>({name,providers:list(currentPage.details?.[name])}))
  const names = new Map(hosts.filter(h=>safeName(h.name,scope)).map(h=>[h.name,h.providers]))
  for (const name of [...Object.keys(inventory.verification||{}),...Object.keys(inventory.cnameReports||{}),...list(inventory.manualHostnames),...marked]) {
    if (safeName(name,scope) && !names.has(name)) names.set(name,list(inventory.discoverySources?.[name]))
  }
  const details=Object.fromEntries(names)
  const rows=buildHostInventory(scope,[...names.keys()], inventory.manualHostnames,inventory.verification,inventory.cnameReports,details)
  const seen = new Set(hosts.map(h=>h.name))
  return rows.map(row=>({...row,source:seen.has(row.hostname)?'Subfinder':list(inventory.manualHostnames).includes(row.hostname)?'Manual':'Collected / marked',type:hostType(row.hostname,scope),evidence:hostEvidence(row),inSnapshot:seen.has(row.hostname)}))
}
export function filterGraphRows(rows, filter, marked) {
  const stars=new Set(marked), needle=filter.query.trim().toLowerCase()
  return rows.filter(row=>(filter.type==='all'||row.type===filter.type) && (filter.evidence==='all'||(filter.evidence==='marked'?stars.has(row.hostname):row.evidence===filter.evidence)) && (!filter.hideDynamic||!row.dynamic) &&
    (!needle||[row.hostname,row.type,...row.providers,...list(row.dns?.ipv4),...list(row.dns?.ipv6)].some(v=>v.toLowerCase().includes(needle))))
    .sort((a,b)=>(filter.group ? HOST_TYPES.indexOf(a.type)-HOST_TYPES.indexOf(b.type):0)||a.hostname.localeCompare(b.hostname))
}

// Viewport is bounded by the number of selected host nodes. Edges carry only
// observed DNS/IP/CNAME/hosting associations; scope edges denote membership.
export function infrastructureGraph(scope, rows, rootData, inventory) {
  const nodes=new Map(), edges=new Map()
  const node=(kind,label,extra={})=>{
    const id=kind+':'+label
    if(!nodes.has(id)) nodes.set(id,{id,kind,label,...extra})
    return id
  }
  const edge=(from,to,kind)=>{edges.set(from+'|'+to+'|'+kind,{from,to,kind})}
  const root=node('scope',scope,{data:rootData})
  const infra=buildInfrastructureRows(scope,rootData,inventory.verification,inventory.bgpReports,inventory.hostingReports)
  const byIP=new Map(infra.map(item=>[item.ip,item]))
  function connectIP(from,ip) {
    const data=byIP.get(ip)
    const target=node('ip',ip,{data})
    edge(from,target,'DNS address')
    if(data?.provider) edge(target,node('provider',data.provider),'Hosting')
    for(const asn of data?.originAsns?.length?data.originAsns:data?.ipinfoASN?[data.ipinfoASN]:[]) edge(target,node('asn',asn),'ASN')
  }
  const apex = infra.filter(row=>row.hostnames.includes(scope))
  if(apex.length) {
    const apexNode=node('apex',scope,{data:rootData})
    edge(root,apexNode,'Scope apex')
    for(const row of apex.slice(0,3)) connectIP(apexNode,row.ip)
  }
  for(const row of rows) {
    const host=node('host',row.hostname,{data:row})
    edge(root,host,'Scope membership')
    if(row.evidence==='verified') for(const ip of [...new Set([...list(row.dns.ipv4),...list(row.dns.ipv6)].map(normalizeIP).filter(Boolean))].slice(0,3)) connectIP(host,ip)
    const aliases=[...new Set(list(row.cname?.cname_chain).filter(hop=>normalizeHostname(hop.hostname)===row.hostname).map(hop=>hop.target).filter(Boolean))]
    for(const alias of aliases.slice(0,2)) edge(host,node('cname',alias),'Observed CNAME')
  }
  return {nodes:[...nodes.values()],edges:[...edges.values()]}
}
