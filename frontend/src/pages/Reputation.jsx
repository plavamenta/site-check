
import { useState } from 'react'
import { useParams } from 'react-router'
import '../styles/editorial-reputation.css'

import VirusTotalReport from '../components/reputation/VirusTotal.jsx'
import IntelligenceSummary from '../components/reputation/IntelligenceSummary.jsx'
import AbuseIPDB from '../components/reputation/AbuseIPDB.jsx'
import URLhaus from '../components/reputation/URLhaus.jsx'
import URLScan from '../components/reputation/URLScan.jsx'

function ReputationDashboard({ domain }) {

  // VirusTotal

  const [url, setUrl] = useState('https://' + domain + '/')
  const [reports, setReports] = useState({})
  const [active, setActive] = useState('domain')
  const [pending, setPending] = useState(null)
  const [consent, setConsent] = useState(false)
  const [expanded, setExpanded] = useState(false)

  // AbuseIPDB

  const [abuseExpanded, setAbuseExpanded] = useState(false)
  const [abusePending, setAbusePending] = useState(false)
  const [addresses, setAddresses] = useState([])
  const [selectedIP, setSelectedIP] = useState('')
  const [abuse, setAbuse] = useState(null)

  // URLhaus

  const [urlhaus, setUrlhaus] = useState(null)
  const [urlhausPending, setUrlhausPending] = useState(false)
  const [urlhausExpanded, setUrlhausExpanded] = useState(false)

  // urlscan.io

  const [urlscan, setUrlscan] = useState(null)
  const [urlscanPending, setUrlscanPending] = useState(false)
  const [urlscanExpanded, setUrlscanExpanded] = useState(false)

  // VIRUSTOTAL LOOKUP

  async function lookup(kind, refresh = false) {

    if (pending || !consent) return

    const targetURL = refresh
      ? reports.url?.target || url.trim()
      : url.trim()

    setActive(kind)
    setPending(kind)

    setReports(previous => ({
      ...previous,
      [kind]: null
    }))

    try {

      const params = new URLSearchParams()

      if (kind === 'url') {
        params.set('url', targetURL)
      }

      if (refresh) {
        params.set('refresh', 'true')
      }

      const query = params.size
        ? '?' + params.toString()
        : ''

      const response = await fetch(
        '/api/reputation/virustotal/' +
        encodeURIComponent(domain) +
        query
      )

      const data = await response.json()

      if (!response.ok) {

        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'Lookup failed'
        )

      }

      setReports(previous => ({
        ...previous,
        [kind]: data
      }))

    } catch (err) {

      setReports(previous => ({
        ...previous,
        [kind]: {
          status: 'error',
          error: err.message
        }
      }))

    } finally {

      setPending(null)

    }
  }

  // ABUSEIPDB LOOKUP

  async function lookupAbuse(ip = '', refresh = false) {

    if (abusePending || !consent) return

    setAbusePending(true)
    setAbuse(null)

    try {

      let target = ip

      // Discover public IP addresses

      if (!target) {

        const discovery = await fetch(
          '/api/discovery/' +
          encodeURIComponent(domain)
        )

        if (!discovery.ok) {
          throw new Error('IP discovery failed')
        }

        const data = await discovery.json()

        const ips = [
          ...new Set(data.public_addresses || [])
        ]

        setAddresses(ips)

        target = ips.includes(selectedIP)
          ? selectedIP
          : ips[0]

        if (!target) {

          setSelectedIP('')

          setAbuse({
            status: 'no_data',
            error: 'No public IP addresses found'
          })

          return
        }
      }

      setSelectedIP(target)

      // Retrieve AbuseIPDB report

      const response = await fetch(
        '/api/reputation/abuseipdb/' +
        encodeURIComponent(target) +
        (refresh ? '?refresh=true' : '')
      )

      const data = await response.json()

      if (!response.ok) {

        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'AbuseIPDB lookup failed'
        )

      }

      setAbuse(data)

    } catch (err) {

      setAbuse({
        status: 'error',
        error: err.message
      })

    } finally {

      setAbusePending(false)

    }
  }

  // URLHAUS LOOKUP

  async function lookupURLhaus(refresh = false) {

   if (urlhausPending || !consent) return

    setUrlhausPending(true)
    setUrlhaus(null)

    try {

      const response = await fetch(
        '/api/reputation/urlhaus/' +
        encodeURIComponent(domain) +
        (refresh ? '?refresh=true' : '')
      )

      const data = await response.json()

      if (!response.ok) {

        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'URLhaus lookup failed'
        ) 

      }

      setUrlhaus(data)

    } catch (err) {

      setUrlhaus({
        status: 'error',
        error: err.message
      })

    } finally {

      setUrlhausPending(false)

    }
  }

  // URLSCAN LOOKUP

  async function lookupURLScan(refresh = false) {

    if (urlscanPending || !consent) return

    setUrlscanPending(true)
    setUrlscan(null)

    try {

      const response = await fetch(
        '/api/reputation/urlscan/' +
        encodeURIComponent(domain) +
        (refresh ? '?refresh=true' : '')
      )

      const data = await response.json()

      if (!response.ok) {

        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'urlscan.io lookup failed'
        )

      }

      setUrlscan(data)

    } catch (err) {

      setUrlscan({
        status: 'error',
        error: err.message
      })

    } finally {

      setUrlscanPending(false)

    }
  }

  // CENTRALIZED REPUTATION CHECK

  function checkReputation() {

    if (
      !consent ||
      pending ||
      abusePending ||
      urlhausPending ||
      urlscanPending
    ) return

    lookup('domain')
    lookupAbuse()
    lookupURLhaus()
    lookupURLScan()

  }

  const checking =
    !!pending ||
    abusePending ||
    urlhausPending ||
    urlscanPending

  return (

    <div className="reputation-page">

      <h2>Reputation Analysis</h2>

      {/* INTELLIGENCE SUMMARY */}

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

            {checking
              ? 'Checking…'
              : 'Check Reputation'}

          </button>

        </div>

        <IntelligenceSummary
          reports={reports}
          pending={pending}

          abuse={abuse}
          abusePending={abusePending}
          onAbuseOpen={() => setAbuseExpanded(true)}

          urlhaus={urlhaus}
          urlhausPending={urlhausPending}
          onURLhausOpen={() => setUrlhausExpanded(true)}

          urlscan={urlscan}
          urlscanPending={urlscanPending}
          onURLScanOpen={() => setUrlscanExpanded(true)}
          
          onOpen={kind => {
            setActive(kind)
            setExpanded(true)
          }}
        />

        <p className="data-source">
          Results are cached for 20 minutes.
        </p>

      </section>

      {/* VIRUSTOTAL */}

      <section className="panel rep-provider rep-virustotal">

        <button
          className="rep-panel-toggle"
          type="button"
          aria-expanded={expanded}
          aria-controls="vt-details"
          onClick={() => setExpanded(!expanded)}
        >

          <span>VirusTotal</span>

          <span>
            {expanded ? '−' : '+'}
          </span>

        </button>

        {expanded && (

          <div id="vt-details">

            <p className="panel-description">
              Investigate domain reputation or
              check a specific public URL.
            </p>

            {/* URL LOOKUP */}

            <div className="rep-actions">

              <input
                aria-label="Public URL to check"
                value={url}
                disabled={!!pending}
                onChange={e => setUrl(e.target.value)}
              />

              <button
                disabled={
                  !!pending ||
                  !consent ||
                  !url.trim()
                }
                onClick={() => lookup('url')}
              >

                {pending === 'url'
                  ? 'Checking…'
                  : 'Check URL'}

              </button>

            </div>

            {/* REPORT TABS AND REFRESH */}

            <div className="rep-views">

              {['domain', 'url'].map(kind => (

                <button
                  key={kind}
                  type="button"
                  className={
                    active === kind
                      ? 'rep-active'
                      : ''
                  }
                  onClick={() => setActive(kind)}
                >

                  {kind === 'domain'
                    ? 'Domain report'
                    : 'URL report'}

                </button>

              ))}

              <button
                type="button"
                className="rep-refresh"
                title="Refresh selected report"
                aria-label="Refresh selected report"
                disabled={
                  !!pending ||
                  !consent ||
                  !reports[active]?.target
                }
                onClick={() => lookup(active, true)}
              >

                <svg
                  width="20"
                  height="20"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  aria-hidden="true"
                >
                  <path d="M20 11a8 8 0 1 0-2.3 6.7" />
                  <path d="M20 4v7h-7" />
                </svg>

              </button>

            </div>

            {/* LOADING */}

            {pending === active && (

              <p className="pending">
                Retrieving VirusTotal results…
              </p>

            )}

            {/* RESULTS */}

            <VirusTotalReport
              key={active + (reports[active]?.target || '')}
              report={reports[active]}
            />

          </div>

        )}

      </section>

      {/* ABUSEIPDB */}

      <AbuseIPDB
        expanded={abuseExpanded}
        onToggle={() => setAbuseExpanded(!abuseExpanded)}
        addresses={addresses}
        selectedIP={selectedIP}
        onSelect={setSelectedIP}
        report={abuse}
        pending={abusePending}
        consent={consent}
        onLookup={lookupAbuse}
      />

      {/* URLHAUS */}

      <URLhaus
          expanded={urlhausExpanded}
          onToggle={() =>
          setUrlhausExpanded(!urlhausExpanded)
      }
      report={urlhaus}
      pending={urlhausPending}
      consent={consent}
      onRefresh={() => lookupURLhaus(true)}
      />

      {/* URLSCAN.IO */}

      <URLScan
        expanded={urlscanExpanded}
        onToggle={() =>
          setUrlscanExpanded(!urlscanExpanded)
        }
        report={urlscan}
        pending={urlscanPending}
        consent={consent}
        onRefresh={() => lookupURLScan(true)}
      />

    </div>

  )
}

export default function Reputation() {

  const { domain } = useParams()

  return (
    <ReputationDashboard
      key={domain}
      domain={domain}
    />
  )
}
