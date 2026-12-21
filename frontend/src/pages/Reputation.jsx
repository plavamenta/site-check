import { useState } from 'react'
import { useParams } from 'react-router'

import { useReputation } from '../hooks/useReputation'
import VirusTotalPanel from '../components/reputation/VirusTotalPanel'
import IntelligenceSummary from '../components/reputation/IntelligenceSummary'
import AbuseIPDB from '../components/reputation/AbuseIPDB'
import URLhaus from '../components/reputation/URLhaus'
import URLScan from '../components/reputation/URLScan'

import '../styles/editorial-reputation.css'

function ReputationDashboard({ domain }) {
  const [consent, setConsent] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [abuseExpanded, setAbuseExpanded] = useState(false)
  const [urlhausExpanded, setUrlhausExpanded] = useState(false)
  const [urlscanExpanded, setUrlscanExpanded] = useState(false)

  const {
    virusTotal,
    abuse,
    urlhaus,
    urlscan,
    checking,
    checkReputation
  } = useReputation(domain, consent)

  return (
    <div className="reputation-page">
      <section className="panel">
        <h3>Intelligence Summary</h3>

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

        <IntelligenceSummary
          reports={virusTotal.reports}
          pending={virusTotal.pending}
          abuse={abuse.report}
          abusePending={abuse.pending}
          onAbuseOpen={() => setAbuseExpanded(true)}
          urlhaus={urlhaus.report}
          urlhausPending={urlhaus.pending}
          onURLhausOpen={() => setUrlhausExpanded(true)}
          urlscan={urlscan.report}
          urlscanPending={urlscan.pending}
          onURLScanOpen={() => setUrlscanExpanded(true)}
          onOpen={kind => {
            virusTotal.setActive(kind)
            setExpanded(true)
          }}
        />

        <p className="data-source">
          Results are cached for 20 minutes.
        </p>
      </section>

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
    </div>
  )
}

export default function Reputation() {
  const { domain } = useParams()

  return <ReputationDashboard key={domain} domain={domain} />
}
