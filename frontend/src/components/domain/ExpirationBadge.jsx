const LABELS = {
  expired: 'Expired',
  critical: 'Critical',
  soon: 'Expiring soon',
  later: 'Not expiring soon',
  unknown: 'Expiry unknown'
}

export default function ExpirationBadge({ status, days = null, count = null }) {
  const details = count !== null ? `${count} ${count === 1 ? 'endpoint' : 'endpoints'}`
    : days === null ? null
      : status === 'expired' ? (days === 0 ? 'Less than 1 d overdue' : `${Math.abs(days)} d overdue`)
        : days === 0 ? 'Today' : `${days} d left`
  return <span className={`expiry-badge expiry-${status}`}>
    {LABELS[status] || LABELS.unknown}{details ? ` · ${details}` : ''}
  </span>
}
