import { useParams } from 'react-router'
import ErrorNotice from '../components/shared/ErrorNotice'
import DomainPanel from '../components/domain/DomainPanel'
import NetworkInfrastructure from '../components/domain/NetworkInfrastructure'
import IPIntelligence from '../components/domain/IPIntelligence'
import IPPrivacy from '../components/domain/IPPrivacy'
import { useDomainInfo } from '../hooks/useDomainInfo'
import BGPInfo from '../components/network/BGPInfo'

import '../styles/editorial-domain.css'

function NetworkIntelligence() {
  const { domain } = useParams()
  const { data, loading, error } = useDomainInfo()

  return (
    <div className="general-info network-intelligence">

      {loading && <p>Retrieving network information...</p>}
      {error && <ErrorNotice message={error} />}

      <NetworkInfrastructure
        key={`network-infrastructure-${domain}`}
        data={data}
        loading={loading}
        error={error}
      />

      <IPIntelligence
        key={`ip-intelligence-${domain}`}
        data={data}
        loading={loading}
      />

      <BGPInfo
        key={`bgp-${domain}`}
        addresses={data?.public_addresses || []}
        hostingDetails={data?.hosting?.ip_details || []}
        domainLoading={loading}
      />

      <DomainPanel
        title="Network Privacy & Proxy Detection"
        accent="#C597D5"
        nested
      >
        <IPPrivacy
          key={domain}
          addresses={data?.public_addresses || []}
        />
      </DomainPanel>
    </div>
  )
}

export default NetworkIntelligence
