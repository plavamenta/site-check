import { useCallback, useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { useInvestigation } from '../hooks/useInvestigation'
import { captureHunting, addPivot, workspaceRoute } from '../utils/investigationCase'
import WorkspaceOverview from '../components/shared/WorkspaceOverview'
import TargetURLPanel from '../components/shared/TargetURLPanel'
import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import AnalysisState from '../components/shared/AnalysisState'
import DomainPanel from '../components/domain/DomainPanel'
import ScriptInventory from '../components/threat-hunting/ScriptInventory'
import ASTAnalysis from '../components/threat-hunting/ASTAnalysis'
import ObfuscationAnalysis from '../components/threat-hunting/ObfuscationAnalysis'
import YARADetection from '../components/threat-hunting/YARADetection'
import ThreatFindings from '../components/threat-hunting/ThreatFindings'
import IOCReputation from '../components/threat-hunting/IOCReputation'
import { openPanel } from '../utils/openPanel'
import IOCExtraction from '../components/threat-hunting/IOCExtraction'
import LocalNetworkReferences from '../components/threat-hunting/LocalNetworkReferences'
import CheckAllProvider from '../context/CheckAllProvider'
import { useCheckAll, useCheckAllStep } from '../hooks/useCheckAll'
import { useAnalysisCheck } from '../hooks/useAnalysisStatus'
import { reportStatus } from '../utils/analysisStatus'
import { useScriptInventory } from '../hooks/useScriptInventory'
import { normalizeClientHostname } from '../hooks/useClientSideAnalysis'

function HuntingWorkspace({ domain }) {
  const { targetURL, changeTarget, includeThirdParty, changeThirdParty, report, loading, error, failure, collect } = useScriptInventory(domain)
  const [selection, setSelection] = useState(null)
  const [reputation, setReputation] = useState(null)
  const [iocFilter, setIOCFilter] = useState(null)
  const investigation = useInvestigation()
  const navigate = useNavigate()
  const onReputationResults = useCallback((id, results) => setReputation({ id, results }), [])
  const snapshotId = report?.ioc_reputation?.snapshot_id
  const selectedId = selection?.snapshotId === snapshotId ? selection?.id : null
  const getEvidence = () => captureHunting(investigation.active, report,
    reputation?.id === snapshotId ? reputation.results : {})
  function pivot(candidate, section) {
    const next = addPivot(getEvidence(), candidate, section)
    investigation.update(next)
    navigate(workspaceRoute(next.pivots.at(-1).hostname, section))
    window.scrollTo(0, 0)
  }
  const selectIndicator = id => setSelection({ snapshotId, id })
  const batch = useCheckAll()
  const busy = loading || batch?.running
  const summary = report?.summary
  const local = report?.local_network
  const ast = report?.ast
  const obfuscation = report?.obfuscation
  const yara = report?.yara
  const threatFindings = report?.threat_findings
  const ioc = report?.ioc
  useCheckAllStep('inventory', () => collect(), { retry: () => collect(true), busy: loading })
  useAnalysisCheck('threat-hunting', 'inventory', report, {
    status: summary && !loading && !error ? (report.truncated || summary.not_collected ? 'partial' : summary.discovered ? 'observed' : 'no_data') : reportStatus(report, { loading, error, failure }),
    detail: summary ? summary.collected + ' / ' + summary.discovered + ' references collected' : null })
  useAnalysisCheck('threat-hunting', 'local-network', report, {
    status: local && !loading && !error ? reportStatus({ status: local.status })
      : report?.summary && !loading && !error ? 'unavailable' : reportStatus(report, { loading, error, failure }),
    detail: local ? local.distinct_hosts + ' local hosts in ' + local.analyzed_scripts + ' inspected scripts' : null
  })
  useAnalysisCheck('threat-hunting', 'static-analysis', report, {
    status: ast && !loading && !error ? reportStatus({ status: ast.status })
      : summary && !loading && !error ? 'unavailable' : reportStatus(report, { loading, error, failure }),
    detail: ast ? ast.complete_scripts + ' complete / ' + ast.parsed_scripts + ' parsed unique scripts' : null
  })
  useAnalysisCheck('threat-hunting', 'obfuscation', report, {
    status: obfuscation && !loading && !error ? reportStatus({ status: obfuscation.status })
      : summary && !loading && !error ? 'unavailable' : reportStatus(report, { loading, error, failure }),
    detail: obfuscation ? obfuscation.scripts_with_indicators + ' / ' + obfuscation.analyzed_scripts + ' unique scripts with indicators' : null
  })
  useAnalysisCheck('threat-hunting', 'yara', report, {
    status: yara && !loading && !error ? reportStatus({ status: yara.status })
      : summary && !loading && !error ? 'unavailable' : reportStatus(report, { loading, error, failure }),
    detail: yara ? yara.scripts_with_matches + ' / ' + yara.scanned_scripts + ' unique scripts with rule matches' : null
  })
  useAnalysisCheck('threat-hunting', 'threat-findings', report, {
    status: threatFindings && !loading && !error ? reportStatus({ status: threatFindings.status })
      : summary && !loading && !error ? 'unavailable' : reportStatus(report, { loading, error, failure }),
    detail: threatFindings ? threatFindings.scripts_with_findings + ' / ' + threatFindings.unique_scripts + ' unique scripts with evidence' : null
  })
  useAnalysisCheck('threat-hunting', 'ioc-extraction', report, {
    status: ioc && !loading && !error ? reportStatus({ status: ioc.status })
      : summary && !loading && !error ? 'unavailable' : reportStatus(report, { loading, error, failure }),
    detail: ioc ? ioc.distinct_indicators + ' distinct candidates in ' + ioc.scripts_with_indicators + ' unique scripts' : null
  })
  const sourceFindings = local?.distinct_hosts ? [{
    severity: 'Informational', title: 'Local network references observed',
    detail: local.distinct_hosts + ' distinct hosts in ' + local.scripts_with_references + ' unique script contents',
    panel: 'local-network-references'
  }] : []
  if (ast?.pattern_occurrences) sourceFindings.push({
    severity: 'Informational', title: 'JavaScript API patterns observed',
    detail: ast.distinct_patterns + ' distinct patterns · ' + ast.pattern_occurrences + ' syntactic occurrences',
    panel: 'javascript-ast-analysis'
  })
  if (obfuscation?.scripts_with_indicators) sourceFindings.push({
    severity: 'Informational', title: 'Obfuscation-related characteristics observed',
    detail: obfuscation.distinct_indicators + ' distinct indicator types in ' + obfuscation.scripts_with_indicators + ' unique scripts',
    panel: 'obfuscation-analysis'
  })
  if (yara?.rule_matches) sourceFindings.push({
    severity: 'Informational', title: 'YARA rules matched',
    detail: yara.distinct_rules_matched + ' distinct rules in ' + yara.scripts_with_matches + ' unique scripts; review required',
    panel: 'yara-detection'
  })


  const findings = threatFindings ? (threatFindings.scripts_with_findings ? [{
    severity: threatFindings.scripts_with_rule_matches ? 'Review' : 'Informational',
    title: 'Consolidated script evidence',
    detail: threatFindings.scripts_with_findings + ' unique scripts with evidence · ' + threatFindings.scripts_with_rule_matches + ' with YARA rule matches',
    panel: 'threat-findings'
  }] : []) : sourceFindings

  return <div className="client-side-page">
    <TargetURLPanel domain={domain} tab="threat-hunting" targetURL={targetURL}
      onTargetChange={value => { batch?.resetSummary(); changeTarget(value) }}
      loading={busy} error={error} onCheck={collect} inputType="text">
      <label className="script-third-party-option">
        <input type="checkbox" checked={includeThirdParty} disabled={busy}
          onChange={event => { batch?.resetSummary(); changeThirdParty(event.target.checked) }} />
        Include referenced cross-origin scripts
      </label>
      <p className="data-source">One selected page · static collection only · no JavaScript execution. Cross-origin collection contacts referenced public providers.</p>
      {loading && <AnalysisState kind="loading" progress>Collecting scripts, extracting indicators, analyzing syntax and obfuscation, and scanning YARA rules…</AnalysisState>}
      <APIOutcomeNotice report={report} />
    </TargetURLPanel>
    <WorkspaceOverview tab="threat-hunting" title="Script Threat Hunting Security Overview" target={report?.api?.target || domain}
      checkDisabled={loading}
      noFindingsMessage="No additional static observations in the collected evidence. Absence of matches does not establish safety."
      findings={findings}
      metrics={[
        { label: 'Script references', value: summary?.discovered ?? null },
        { label: 'Collected references', value: summary?.collected ?? null },
        { label: 'Unique SHA-256 hashes', value: summary?.unique_contents ?? null },
        { label: 'Not collected', value: summary?.not_collected ?? null },
        { label: 'Scripts with findings', value: threatFindings?.scripts_with_findings ?? null },
        { label: 'Scripts with YARA matches', value: yara?.scripts_with_matches ?? null },
        { label: 'IOC candidates', value: ioc?.distinct_indicators ?? null },
        { label: 'IOC provider results', value: snapshotId && reputation?.id === snapshotId ? Object.keys(reputation.results).length : null }
      ]}
      notice="Static collection, AST, obfuscation features and local YARA matches. Evidence is grouped by unique script; heuristics and artifact signatures require contextual review. No confirmed malware verdict is produced." />
    {summary && <div className="ioc-reputation-actions">
      <button type="button" disabled={busy} onClick={() => investigation.persist(getEvidence())}>Save current script investigation</button>
    </div>}
    <DomainPanel anchor="threat-findings" title="Threat Findings" accent="#F4D2B9">
      <ThreatFindings key={(report?.api?.checked_at || 'initial') + ':' + targetURL} report={report} loading={loading}
        onIOCSelect={hash => { setIOCFilter({ snapshotId, hash }); openPanel('ioc-extraction') }} />
    </DomainPanel>
    <DomainPanel anchor="ioc-extraction" title="IOC Extraction" accent="#91C995">
      <IOCExtraction key={(report?.api?.checked_at || 'initial') + ':' + targetURL + ':' + (iocFilter?.snapshotId === snapshotId ? iocFilter?.hash || '' : '')} report={report} loading={loading}
        initialSearch={iocFilter?.snapshotId === snapshotId ? iocFilter?.hash : ''} onPivot={pivot}
        onReputationSelect={id => { selectIndicator(id); openPanel('ioc-reputation') }} />
    </DomainPanel>
    <DomainPanel anchor="ioc-reputation" title="IOC Reputation" accent="#90C6DA" mountInitially>
      <IOCReputation key={(snapshotId || 'initial') + ':' + targetURL}
        report={report} loading={loading} selectedId={selectedId} onSelect={selectIndicator} onResultsChange={onReputationResults} onPivot={pivot} />
    </DomainPanel>
    <DomainPanel anchor="script-inventory" title="Script Inventory" accent="#66D9C7" defaultExpanded>
      <ScriptInventory key={(report?.api?.checked_at || 'initial') + ':' + targetURL} report={report} loading={loading} />
    </DomainPanel>
    <DomainPanel anchor="local-network-references" title="Local Network References" accent="#F2D479">
      <LocalNetworkReferences key={(report?.api?.checked_at || 'initial') + ':' + targetURL} report={report} loading={loading} />
    </DomainPanel>
    <DomainPanel anchor="javascript-ast-analysis" title="JavaScript AST Analysis" accent="#84B8ED">
      <ASTAnalysis key={(report?.api?.checked_at || 'initial') + ':' + targetURL} report={report} loading={loading} />
    </DomainPanel>
    <DomainPanel anchor="obfuscation-analysis" title="Obfuscation Analysis" accent="#C597D5">
      <ObfuscationAnalysis key={(report?.api?.checked_at || 'initial') + ':' + targetURL} report={report} loading={loading} />
    </DomainPanel>
    <DomainPanel anchor="yara-detection" title="YARA Detection" accent="#F38C9B">
      <YARADetection key={(report?.api?.checked_at || 'initial') + ':' + targetURL} report={report} loading={loading} />
    </DomainPanel>
  </div>
}

export default function ThreatHunting() {
  const { domain } = useParams()
  const hostname = normalizeClientHostname(domain)
  return <CheckAllProvider key={hostname} tab="threat-hunting"><HuntingWorkspace domain={hostname} /></CheckAllProvider>
}
