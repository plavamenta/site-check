import { reportStatus } from '../utils/analysisStatus'
import CheckAllProvider from '../context/CheckAllProvider'
import { useCheckAllStep } from '../hooks/useCheckAll'
import { useAnalysisCheck } from '../hooks/useAnalysisStatus'
import WorkspaceOverview from '../components/shared/WorkspaceOverview'
import AnalysisState from '../components/shared/AnalysisState'
import { expirationStatus, endpointExpirySummary } from '../utils/expiration'
import APIOutcomeNotice from '../components/shared/APIOutcomeNotice'
import ErrorNotice from '../components/shared/ErrorNotice'
import { useParams } from 'react-router'

import { useDomainInfo } from '../hooks/useDomainInfo'
import DomainRegistration from '../components/domain/DomainRegistration'
import TLSCertificates from '../components/domain/TLSCertificates'
import DNSComparison from '../components/domain/DNSComparison'
import DNSRecords from '../components/domain/DNSRecords'
import DNSSecurity from '../components/domain/DNSSecurity'
import DomainPanel from '../components/domain/DomainPanel'
import CertificateHistory from '../components/domain/CertificateHistory'
import DNSHistory from '../components/domain/DNSHistory'
import DomainTimeline from '../components/domain/DomainTimeline'
import { useDomainHistory } from '../hooks/useDomainHistory'


function GeneralWorkspace() {
  const { domain } = useParams()
  const { data, loading, error, failure, retry } = useDomainInfo()
  const dnsHistory = useDomainHistory(domain, 'dns-history', 'resolutions')
  const certificateHistory = useDomainHistory(domain, 'certificate-history', 'certificates')
  useCheckAllStep('history', () => dnsHistory.lookup(), { retry: () => dnsHistory.lookup(true), busy: dnsHistory.pending })
  useCheckAllStep('ct', () => certificateHistory.lookup(), { retry: () => certificateHistory.lookup(true), busy: certificateHistory.pending })
  useAnalysisCheck('general', 'history', dnsHistory.report, { loading: dnsHistory.pending, error: dnsHistory.error, failure: dnsHistory.failure })
  useAnalysisCheck('general', 'ct', certificateHistory.report, { loading: certificateHistory.pending, error: certificateHistory.error, failure: certificateHistory.failure })
  useCheckAllStep('base', null, { retry, busy: loading, skipReason: error || (!loading && !data ? 'No domain data available' : null) })

  const registration = data?.registration
  const expiry = expirationStatus(registration?.error ? null : registration?.expiration_date, Date.parse(data?.api?.checked_at))
  const endpoints = data?.endpoints || []
  const certificates = endpoints.filter(item => item.ssl?.certificate_present || item.ssl?.fingerprint_sha256 || item.ssl?.expiration_date)
  const verified = certificates.filter(item => item.ssl?.valid === true)
  const assessed = certificates.filter(item => typeof item.ssl?.valid === 'boolean')
  const expiryEntries = endpointExpirySummary(certificates, Date.parse(data?.api?.checked_at)).entries
  const expiring = expiryEntries.filter(item => ['expired', 'critical', 'soon'].includes(item.status))
  const findings = [
    ...(['expired', 'critical', 'soon'].includes(expiry.status) ? [{
      severity: 'Warning', title: 'Domain expiration', detail: expiry.status === 'expired' ? 'Reported registration expiration has passed.' : 'Reported registration expires in ' + expiry.days + ' days.', panel: 'domain-registration'
    }] : []),
    ...expiring.map(item => ({
      severity: 'Warning', title: 'Certificate expiration', detail: item.ip + ': ' + (item.status === 'expired' ? 'Expired' : item.days + ' days remaining'), panel: 'domain-tls'
    })),
    ...certificates.filter(item => item.ssl?.valid === false && !item.ssl?.expired).map(item => ({
      severity: 'Review', title: 'Certificate validation failed', detail: item.ip, panel: 'domain-tls'
    }))
  ]
  useAnalysisCheck('general', 'registration', registration, { loading, error, reason: error || (registration?.error ? 'Registration lookup: ' + registration.error : 'No registration details were returned.'), status: loading ? 'checking' : error ? reportStatus(registration ? { status: registration.error ? 'unavailable' : 'ok' } : null, { error, failure }) : registration?.error ? 'unavailable' : registration?.registration_date || registration?.expiration_date || registration?.registrar ? 'observed' : registration ? 'unavailable' : 'not_checked', cached: data?.api?.cached, target: domain, checkedAt: data?.api?.checked_at })
  useAnalysisCheck('general', 'tls', null, {
    reason: error || (certificates.length ? 'Some endpoints did not return a certificate that could be assessed.' : 'No certificate could be read from the sampled addresses.'),
    status: loading ? 'checking' : error ? reportStatus(certificates.length ? { status: 'ok' } : null, { error, failure }) : certificates.length ? (certificates.length < endpoints.length || assessed.length < certificates.length ? 'partial' : 'observed') : data ? 'unavailable' : 'not_checked',
    cached: data?.api?.cached, target: domain, checkedAt: data?.api?.checked_at, detail: certificates.length ? certificates.length + ' certificate endpoints' : null
  })
  return (
    <div className="general-info">

      {loading && <AnalysisState kind="loading">Retrieving domain information…</AnalysisState>}
      {error && <ErrorNotice message={error} />}
      <APIOutcomeNotice report={data} />

      <WorkspaceOverview tab="general" title="Domain Intelligence Security Overview" target={domain}
        metrics={[
          { label: 'Domain days remaining', value: expiry.days },
          { label: 'Certificate endpoints', value: data && endpoints.length ? certificates.length : null },
          { label: 'Verified TLS endpoints', value: assessed.length ? verified.length : null },
          { label: 'Expiring / expired certificates', value: expiryEntries.some(item => item.days != null) ? expiring.length : null, tone: expiring.length ? 'sitecheck-warning' : 'sitecheck-info' }
        ]} findings={findings} />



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

      <DomainPanel anchor="domain-ct" title="Certificate Transparency History" accent="#E8BB7D">
        <CertificateHistory key={domain} domain={domain} state={certificateHistory} />
      </DomainPanel>

      <DomainPanel anchor="domain-dns" title="DNS Records" accent="#91C995" nested>
        <DNSRecords
          key={`dns-records-${domain}`}
          domain={domain}
        />
      </DomainPanel>

      <DomainPanel anchor="domain-dns-comparison" title="DNS Resolver Comparison" accent="#91C995">
        <DNSComparison domain={domain} resolutionSource={data?.resolution_source} addressStatus={data?.dns_address_status}/>
      </DomainPanel>

      <DomainPanel anchor="domain-history" title="Historical DNS Resolutions" accent="#84B8ED">
        <DNSHistory key={domain} domain={domain} domainData={data} state={dnsHistory} />
      </DomainPanel>

      <DomainPanel anchor="domain-dns-security" title="DNS Security" accent="#F38C9B" nested>
        <DNSSecurity
          key={`dns-security-${domain}`}
          domain={domain}
        />
      </DomainPanel>

      <DomainPanel anchor="domain-timeline" title="Infrastructure Change Timeline" accent="#84B8ED" defaultExpanded>
        <DomainTimeline key={domain} domain={domain} domainData={data} dnsState={dnsHistory} ctState={certificateHistory} />
      </DomainPanel>
    </div>
  )
}

export default function GeneralInfo() {
  const { domain } = useParams()
  return <CheckAllProvider key={domain} tab="general"><GeneralWorkspace /></CheckAllProvider>
}
