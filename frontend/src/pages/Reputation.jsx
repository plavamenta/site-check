import CheckAllProvider from '../context/CheckAllProvider'
import { useCheckAllStep } from '../hooks/useCheckAll'
import { CheckAllStatus } from '../components/shared/CheckAllControls'
import RetryNotice from '../components/shared/RetryNotice'
import { useAnalysisCheck, useTabAnalysis, useOverviewEvidence } from '../hooks/useAnalysisStatus'
import { LastAnalysis } from '../components/shared/WorkspaceOverview'
import { useEffect, useRef, useState } from 'react'
import { useParams } from 'react-router'

import { useReputation } from '../hooks/useReputation'
import VirusTotalPanel from '../components/reputation/VirusTotalPanel'
import IntelligenceSummary from '../components/reputation/IntelligenceSummary'
import AbuseIPDB from '../components/reputation/AbuseIPDB'
import URLhaus from '../components/reputation/URLhaus'
import URLScan from '../components/reputation/URLScan'
import ThreatFox from '../components/reputation/ThreatFox'
import RelatedIndicators from '../components/reputation/RelatedIndicators'
import ProviderHealth from '../components/reputation/ProviderHealth'


function ReputationDashboard({ domain }) {
  const [consent, setConsent] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [abuseExpanded, setAbuseExpanded] = useState(false)
  const [urlhausExpanded, setUrlhausExpanded] = useState(false)
  const [urlscanExpanded, setUrlscanExpanded] = useState(false)
  const [threatfoxExpanded, setThreatfoxExpanded] = useState(false)

  const pageRef = useRef(null)
  const [scrollRequest, setScrollRequest] = useState(null)

  const {
    virusTotal,
    abuse,
    urlhaus,
    urlscan,
    threatfox,
    threatfoxIP,
    checking,
    checkReputation
  } = useReputation(domain, consent)

  useAnalysisCheck('reputation', 'virustotal-domain', virusTotal.reports.domain, { loading: virusTotal.pending === 'domain' })
  useAnalysisCheck('reputation', 'virustotal-url', virusTotal.reports.url, { loading: virusTotal.pending === 'url' })
  useAnalysisCheck('reputation', 'abuse', abuse.report, { loading: abuse.pending })
  useAnalysisCheck('reputation', 'urlhaus', urlhaus.report, { loading: urlhaus.pending })
  useAnalysisCheck('reputation', 'urlscan', urlscan.report, { loading: urlscan.pending })
  useAnalysisCheck('reputation', 'threatfox', threatfox.report, { loading: threatfox.pending })
  useAnalysisCheck('reputation', 'threatfox-ip', threatfoxIP.report, { loading: threatfoxIP.pending })
  const analysis = useTabAnalysis('reputation')

  // Retrying shares data with providers again, so it needs the same consent.
  const needsConsent = consent ? null : 'Confirm sharing public indicators with the providers first'
  const again = run => ({ retry: consent ? run : null, skipReason: needsConsent })
  useCheckAllStep('virustotal-domain', null, { ...again(() => virusTotal.lookup('domain', true)), busy: Boolean(virusTotal.pending) })
  useCheckAllStep('virustotal-url', null, { ...again(() => virusTotal.lookup('url', true)), busy: Boolean(virusTotal.pending) })
  useCheckAllStep('abuse', null, { ...again(() => abuse.lookup(abuse.selectedIP, true)), busy: abuse.pending })
  useCheckAllStep('urlhaus', null, { ...again(() => urlhaus.lookup(true)), busy: urlhaus.pending })
  useCheckAllStep('urlscan', null, { ...again(() => urlscan.lookup(true)), busy: urlscan.pending })
  useCheckAllStep('threatfox', null, { ...again(() => threatfox.lookup(true)), busy: threatfox.pending })
  useCheckAllStep('threatfox-ip', null, { ...again(() => threatfoxIP.lookup(threatfoxIP.report?.target || abuse.selectedIP, true)), busy: threatfoxIP.pending })

  const providerReports = [
    ['VirusTotal domain', virusTotal.reports.domain], ['VirusTotal URL', virusTotal.reports.url],
    ['AbuseIPDB', abuse.report], ['URLhaus', urlhaus.report], ['urlscan.io', urlscan.report],
    ['ThreatFox domain', threatfox.report], ['ThreatFox IP', threatfoxIP.report]
  ]
  const observed = providerReports.filter(([, report]) => ['ok', 'partial', 'no_data'].includes(report?.api?.status))
  const reputationFindings = observed.flatMap(([name, report]) => {
    const flagged = (report.stats?.malicious || 0) + (report.stats?.suspicious || 0)
    if (flagged) return [{ severity: 'Review', title: name + ' — flagged engines', detail: flagged + ' malicious/suspicious engine reports', panel: 'rep-virustotal' }]
    if (report.total_reports > 0) return [{ severity: 'Review', title: name + ' — abuse reports', detail: report.total_reports + ' reports', panel: 'rep-abuseipdb' }]
    if (report.url_count > 0) return [{ severity: 'Review', title: name + ' — listed URLs', detail: report.url_count + ' URLs', panel: 'rep-urlhaus' }]
    if (report.malicious_count > 0) return [{ severity: 'Review', title: name + ' — flagged scans', detail: report.malicious_count + ' returned flagged scans', panel: 'rep-urlscan' }]
    if (report.returned_count > 0) return [{ severity: 'Review', title: name + ' — matching IOC records', detail: report.returned_count + ' records', panel: 'rep-threatfox' }]
    return []
  })
  useOverviewEvidence('reputation', { target: domain, metrics: [{ label: 'Provider results', value: observed.length || null }, { label: 'VirusTotal domain flagged engines', value: observed.some(([label, r]) => label === 'VirusTotal domain' && r.stats && Number.isFinite(r.stats.malicious) && Number.isFinite(r.stats.suspicious)) ? virusTotal.reports.domain.stats.malicious + virusTotal.reports.domain.stats.suspicious : null }], findings: reputationFindings, checkedAt: analysis.lastChecked })

  // Scroll only after React has rendered the expanded panel.
  useEffect(() => {
    if (!scrollRequest) return

    const panel = pageRef.current?.querySelector(
      `.rep-provider.rep-${scrollRequest.provider}`
    )

    if (!panel) return

    panel.querySelector('.rep-panel-toggle')?.focus({
      preventScroll: true
    })

    const reduceMotion = window.matchMedia(
      '(prefers-reduced-motion: reduce)'
    ).matches

    panel.scrollIntoView({
      behavior: reduceMotion ? 'auto' : 'smooth',
      block: 'start'
    })
  }, [scrollRequest])

  function openProvider(provider, kind) {
    switch (provider) {
      case 'virustotal':
        virusTotal.setActive(kind)
        setExpanded(true)
        break

      case 'abuseipdb':
        setAbuseExpanded(true)
        break

      case 'urlhaus':
        setUrlhausExpanded(true)
        break

      case 'urlscan':
        setUrlscanExpanded(true)
        break

      case 'threatfox':
        setThreatfoxExpanded(true)
        break

      default:
        return
    }

    setScrollRequest({ provider })
  }

  return (
    <div className="reputation-page" ref={pageRef}>
      <section className="panel reputation-summary">
        <h3>Intelligence Summary</h3>
        <LastAnalysis value={analysis.lastChecked} />

        <label className="rep-consent">
          <input
            type="checkbox"
            checked={consent}
            onChange={e => setConsent(e.target.checked)}
          />

          I confirm the public indicators I check
          contain no confidential or personally
          identifiable information and may be shared
          with the listed providers.
        </label>

        <div className="rep-actions">
          <button
            disabled={checking || !consent}
            onClick={checkReputation}
          >
            {checking ? 'Checking…' : 'Check Reputation'}
          </button>
        </div>

        <RetryNotice tab="reputation" rows={analysis.coverage} />
        <CheckAllStatus />

        <IntelligenceSummary
          reports={virusTotal.reports}
          pending={virusTotal.pending}
          abuse={abuse.report}
          abusePending={abuse.pending}
          onAbuseOpen={() => openProvider('abuseipdb')}
          urlhaus={urlhaus.report}
          urlhausPending={urlhaus.pending}
          onURLhausOpen={() => openProvider('urlhaus')}
          urlscan={urlscan.report}
          urlscanPending={urlscan.pending}
          onURLScanOpen={() => openProvider('urlscan')}
          threatfox={threatfox.report}
          threatfoxPending={threatfox.pending}
          threatfoxIP={threatfoxIP.report}
          threatfoxIPPending={threatfoxIP.pending}
          onThreatFoxOpen={() => openProvider('threatfox')}
          onOpen={kind => openProvider('virustotal', kind)}
        />

        <p className="data-source">
          Provider event times are independent of lookup timestamps (UTC). Results are cached for 20 minutes.
          ThreatFox is an optional manual IOC lookup.
        </p>
      </section>

      <ProviderHealth reports={providerReports} />

      <RelatedIndicators domain={domain} reports={{
        virusTotal: virusTotal.reports,
        abuse: abuse.report,
        urlhaus: urlhaus.report,
        urlscan: urlscan.report,
        threatfox: { domain: threatfox.report, ip: threatfoxIP.report }
      }} />

      <VirusTotalPanel
        expanded={expanded}
        onToggle={() => setExpanded(!expanded)}
        consent={consent}
        virusTotal={virusTotal}
      />

      <AbuseIPDB
        expanded={abuseExpanded}
        onToggle={() => setAbuseExpanded(!abuseExpanded)}
        addresses={abuse.addresses}
        selectedIP={abuse.selectedIP}
        onSelect={abuse.setSelectedIP}
        report={abuse.report}
        pending={abuse.pending}
        consent={consent}
        onLookup={abuse.lookup}
      />

      <URLhaus
        expanded={urlhausExpanded}
        onToggle={() => setUrlhausExpanded(!urlhausExpanded)}
        report={urlhaus.report}
        pending={urlhaus.pending}
        consent={consent}
        onRefresh={() => urlhaus.lookup(true)}
      />

      <URLScan
        expanded={urlscanExpanded}
        onToggle={() => setUrlscanExpanded(!urlscanExpanded)}
        report={urlscan.report}
        pending={urlscan.pending}
        consent={consent}
        onRefresh={() => urlscan.lookup(true)}
      />

      <ThreatFox expanded={threatfoxExpanded} onToggle={() => setThreatfoxExpanded(!threatfoxExpanded)}
        domain={domain} domainReport={threatfox} ipReport={threatfoxIP}
        addresses={abuse.addresses} consent={consent} />


    </div>
  )
}

export default function Reputation() {
  const { domain } = useParams()

  return <CheckAllProvider key={domain} tab="reputation"><ReputationDashboard domain={domain} /></CheckAllProvider>
}
