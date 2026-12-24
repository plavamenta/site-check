import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import ErrorNotice from '../components/shared/ErrorNotice'
import { useParams } from 'react-router'

import { useDomainInfo } from '../hooks/useDomainInfo'
import DomainRegistration from '../components/domain/DomainRegistration'
import TLSCertificates from '../components/domain/TLSCertificates'
import DNSRecords from '../components/domain/DNSRecords'
import DNSSecurity from '../components/domain/DNSSecurity'
import DomainPanel from '../components/domain/DomainPanel'
import CertificateHistory from '../components/domain/CertificateHistory'
import DNSHistory from '../components/domain/DNSHistory'

import '../styles/editorial-domain.css'

function GeneralInfo() {
  const { domain } = useParams()
  const { data, loading, error } = useDomainInfo()

  return (
    <div className="general-info">

      {loading && <p>Retrieving domain information...</p>}
      {error && <ErrorNotice message={error} />}
      <APIOutcomeNotice report={data} />

      <DomainRegistration
        registration={data?.registration}
        checkedAt={data?.api?.checked_at}
        loading={loading}
        error={error}
      />

      <TLSCertificates
        domain={domain}
        endpoints={data?.endpoints || []}
        checkedAt={data?.api?.checked_at}
        loading={loading}
        error={error}
      />

      <DomainPanel title="Certificate Transparency History" accent="#E8BB7D">
        <CertificateHistory key={domain} domain={domain} />
      </DomainPanel>

      <DomainPanel title="DNS Records" accent="#91C995" nested>
        <DNSRecords
          key={`dns-records-${domain}`}
          domain={domain}
        />
      </DomainPanel>

      <DomainPanel title="Historical DNS Resolutions" accent="#84B8ED">
        <DNSHistory key={domain} domain={domain} domainData={data} />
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
