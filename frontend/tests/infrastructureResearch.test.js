import test from 'node:test'
import assert from 'node:assert/strict'
import { domainObservation, domainTimeline, cleanDomainObservations } from '../src/utils/domainTimeline.js'
import { cleanDiscoveryResearch, compareDiscoverySnapshots, snapshotFromInventory, discoveryGraphRows, filterGraphRows, infrastructureGraph, hostType, hostEvidence, DEFAULT_DISCOVERY_FILTER } from '../src/utils/discoveryResearch.js'
import { readResearch, writeResearch, clearResearch } from '../src/utils/researchStorage.js'
const scope='example.com', at='2026-01-01T00:00:00Z', later='2026-01-02T00:00:00Z'
const api=(checked_at=at,status='ok')=>({checked_at,status})
const base=(time,ip,provider,asn,issuer)=>({domain:scope,api:api(time),ipv4:[ip],ipv6:[],public_addresses:[ip],
  dns_address_status:{ipv4:'ok',ipv6:'no_data'},dns_records:{MX:['mail.example.com'],NS:['ns.example.com'],CNAME:[]},dns_errors:{},
  hosting:{ip_details:[{ip,provider,asn}]},endpoints:[{ip,ssl:{issuer_dn:issuer}}]})
test('domain snapshots compare only known complete sets, not missing hosting or unknown DNS',()=>{
 const first=domainObservation(scope,base(at,'1.1.1.1','A','AS1','CA1'))
 const second=domainObservation(scope,base(later,'8.8.8.8','B','AS2','CA2'))
 const events=domainTimeline(scope,null,null,[first,second])
 assert.equal(events.length,4)
 assert.ok(events.every(e=>e.since===at&&e.at===later))
 assert.ok(events.some(e=>e.title.includes('Hosting providers')))
 const incomplete=base(later,'8.8.8.8',null,null,null)
 incomplete.dns_address_status.ipv4='partial'
 assert.equal(domainTimeline(scope,null,null,[first,domainObservation(scope,incomplete)]).length,0)
 assert.equal(domainObservation('other.com',incomplete),null)
 assert.equal(cleanDomainObservations({observations:[first,second,{...first,domain:'other.com'}]},scope).observations.length,2)
})
test('passive history reports earliest returned observations without inventing exact change dates or descendant issuer changes',()=>{
 const dns={domain:scope,api:api(),resolutions:[{ip:'1.1.1.1',observed_at:later},{ip:'1.1.1.1',observed_at:at},{ip:'8.8.8.8',observed_at:later}]}
 const ct={domain:scope,api:api(),certificates:[{issuer:'CA1',logged_at:at,names:[scope]},{issuer:'CA2',logged_at:later,names:['shop.example.com']},{issuer:'CA1',logged_at:later,names:[scope]}]}
 const events=domainTimeline(scope,dns,ct,[])
 assert.equal(events.length,3)
 assert.ok(events.every(e=>!e.since))
 assert.equal(events.find(e=>e.id==='dns:1.1.1.1').at,at)
 assert.equal(events.filter(e=>e.kind==='ct').length,1)
})
const snap=(id,time,names)=>snapshotFromInventory(scope,{domain:scope,api:api(time),snapshot_id:id.repeat(32),retained_count:names.length,total_found:names.length}, {names,details:Object.fromEntries(names.map(name=>[name,['crtsh']]))})
test('compare full retained snapshots, not page differences; reject incomplete/cross-scope evidence',()=>{
 const old=snap('a',at,['mail.example.com','dev.example.com']), next=snap('b',later,['mail.example.com','api.example.com'])
 const result=compareDiscoverySnapshots(old,next)
 assert.deepEqual(result.added.map(x=>x.name),['api.example.com'])
 assert.deepEqual(result.removed.map(x=>x.name),['dev.example.com'])
 assert.equal(result.unchanged,1)
 assert.equal(compareDiscoverySnapshots(next,old),null)
 assert.equal(compareDiscoverySnapshots(old,{...next,scope:'other.com'}),null)
 assert.throws(()=>snapshotFromInventory(scope,{domain:scope,api:api(),snapshot_id:'a'.repeat(32),retained_count:2,total_found:2},{names:['mail.example.com'],details:{}}),/full retained/)
 assert.equal(cleanDiscoveryResearch({snapshots:[old,next],marked:['mail.example.com','bad.example.net']},scope).marked.length,1)
})
test('CT provenance and DNS verification are distinguished; categories match hostname tokens and numeric suffixes',()=>{
 assert.equal(hostType('mail02.example.com',scope),'Mail')
 assert.equal(hostType('vpn1.example.com',scope),'VPN')
 assert.equal(hostType('api.example.com',scope),'API')
 assert.equal(hostType('rapid.example.com',scope),'Other')
 assert.equal(hostEvidence({providers:['crtsh','shodanct']}),'ct-only')
 assert.equal(hostEvidence({providers:['crtsh','virustotal']}),'passive')
 assert.equal(hostEvidence({providers:['crtsh'],dns:{status:'Resolved',ipv4:['1.1.1.1']}}),'verified')
 assert.equal(hostEvidence({providers:['crtsh'],dns:{status:'NXDOMAIN'}}),'not-resolved')
 assert.equal(hostEvidence({providers:['crtsh'],cname:{cname_chain:[{hostname:'mail.example.com',target:'mail.provider.test'}]}}),'cname-observed')
})
test('graph uses exact observed IP joins, includes marked names, and does not resolve passive-only hosts',()=>{
 const snapshot=snap('a',at,['mail.example.com','api.example.com'])
 const inventory={verification:{'mail.example.com':{domain:'mail.example.com',status:'Resolved',ipv4:['1.1.1.1'],ipv6:[],public_addresses:['1.1.1.1']}},
 hostingReports:{'1.1.1.1':{report:{ip:'1.1.1.1',provider:'Example provider',asn:'AS1'}}},bgpReports:{},cnameReports:{},manualHostnames:[],discoverySources:{}}
 const rows=discoveryGraphRows(scope,snapshot,null,inventory,['old.example.com'])
 assert.equal(rows.length,3)
 assert.equal(filterGraphRows(rows,{...DEFAULT_DISCOVERY_FILTER,evidence:'marked'},['old.example.com'])[0].hostname,'old.example.com')
 assert.equal(filterGraphRows(rows,{...DEFAULT_DISCOVERY_FILTER,evidence:'ct-only'},[])[0].hostname,'api.example.com')
 const graph=infrastructureGraph(scope,rows,{},inventory)
 assert.ok(graph.edges.some(e=>e.from==='host:mail.example.com'&&e.to==='ip:1.1.1.1'))
 assert.ok(graph.edges.some(e=>e.from==='ip:1.1.1.1'&&e.to==='provider:Example provider'))
 assert.ok(!graph.edges.some(e=>e.from==='host:api.example.com'))
})
test('local research is feature/scope isolated, survives reload and fails safely on quota error',()=>{
 const data=new Map(),storage={setItem:(k,v)=>data.set(k,v),getItem:k=>data.get(k),removeItem:k=>data.delete(k)}
 const record={marked:['mail.example.com']}
 assert.equal(writeResearch('discovery',scope,record,storage),true)
 assert.deepEqual(readResearch('discovery',scope,{},storage),record)
 assert.deepEqual(readResearch('discovery','shop.example.com',{},storage),{})
 assert.deepEqual(readResearch('domain-history',scope,{},storage),{})
 assert.equal(writeResearch('discovery',scope,record,{setItem(){throw Error('quota')}}),false)
 assert.equal(clearResearch('discovery',scope,storage),true)
 assert.deepEqual(readResearch('discovery',scope,{},storage),{})
})
