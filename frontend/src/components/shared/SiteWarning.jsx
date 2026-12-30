import { useSyncExternalStore } from 'react'
import { siteWarning, subscribeAvailability } from '../../utils/siteAvailability'
import { formatDateTime } from '../../utils/formatters'

const MESSAGES = {
  unreachable: ['This site appears to be down', row => 'No response from ' + row.url + '. The domain may not resolve, the server may be offline, or the connection failed.'],
  server_error: ['This site appears to be down', row => row.url + ' answered with an error (HTTP ' + row.status + ').'],
  refused: ['This site is not serving its page', row => row.url + ' answered HTTP ' + row.status + '. It may have been taken down, or it blocks automated clients.'],
  missing: ['This page was not found', row => 'HTTP ' + row.status + ' for ' + row.url + '. The server responds, but not at this address.'],
  certificate: ['HTTPS on this site is not working', row => 'The TLS connection or certificate check failed for ' + row.url + '.']
}

export default function SiteWarning({ domain }) {
  const host = domain.toLowerCase().replace(/\.$/, '')
  const warning = useSyncExternalStore(subscribeAvailability, () => siteWarning(host), () => null)
  if (!warning) return null
  const [title, detail] = MESSAGES[warning.state]
  return <div className="site-warning" role="alert">
    <strong>{title}</strong>
    <p>{detail(warning)}</p>
    <p className="data-source">Seen from the Site/Check server{warning.checkedAt ? ' · ' + formatDateTime(warning.checkedAt, { utc: true, compact: true }) : ''}. Checks that read the page may not complete; domain and reputation lookups still work.</p>
  </div>
}
