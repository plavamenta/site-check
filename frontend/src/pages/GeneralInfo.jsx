import ErrorNotice from '../components/shared/ErrorNotice'
import { useState, useEffect } from 'react'
import { useParams } from 'react-router'

import { apiRequest } from '../api/client'
import DomainRegistration from '../components/domain/DomainRegistration'
import NetworkInfrastructure from '../components/domain/NetworkInfrastructure'
import IPIntelligence from '../components/domain/IPIntelligence'
import TLSCertificates from '../components/domain/TLSCertificates'
import DNSRecords from '../components/domain/DNSRecords'
import DNSSecurity from '../components/domain/DNSSecurity'
import IPPrivacy from '../components/domain/IPPrivacy'
import DomainPanel from '../components/domain/DomainPanel'

import '../styles/editorial-domain.css'

function GeneralInfo() {
  const { domain } = useParams()
  const [result, setResult] = useState(null)

  useEffect(() => {
    const controller = new AbortController()

    async function fetchDomainInfo() {
      try {
        const data = await apiRequest(
          `/api/domain/${encodeURIComponent(domain)}`,
          {
            signal: controller.signal,
            errorMessage: 'Domain lookup failed'
          }
        )

        if (!controller.signal.aborted) {
          setResult({ domain, data })
        }
      } catch (err) {
        if (!controller.signal.aborted && err.name !== 'AbortError') {
          setResult({ domain, error: err.message })
        }
      }
    }

    fetchDomainInfo()
    return () => controller.abort()
  }, [domain])

  const current = result?.domain === domain ? result : null
  const loading = !current
  const data = current?.data
  const error = current?.error

  return (
    <div className="general-info">

      {loading && <p>Retrieving domain information...</p>}
      {error && <ErrorNotice message={error} />}

      <DomainRegistration
        registration={data?.registration}
        loading={loading}
        error={error}
      />

      <NetworkInfrastructure
        data={data}
        loading={loading}
        error={error}
      />

      <IPIntelligence
        data={data}
        loading={loading}
      />

      <DomainPanel title="Network Privacy & Proxy Detection" accent="#C597D5" nested>
        <IPPrivacy
          key={domain}
          addresses={data?.public_addresses || []}
        />
      </DomainPanel>

      <TLSCertificates
        domain={domain}
        endpoints={data?.endpoints || []}
        loading={loading}
        error={error}
      />

      <DomainPanel title="DNS Records" accent="#91C995" nested>
        <DNSRecords
          key={`dns-records-${domain}`}
          domain={domain}
        />
      </DomainPanel>

      <DomainPanel title="DNS Security" accent="#F38C9B" nested>
        <DNSSecurity
          key={`dns-security-${domain}`}
          domain={domain}
        />
      </DomainPanel>
    </div>
  )
}

export default GeneralInfo
