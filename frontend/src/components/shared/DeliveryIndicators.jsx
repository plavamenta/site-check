import { DELIVERY_LABELS } from '../../utils/deliveryIndicators'

export default function DeliveryIndicators({ indicators = [], empty = 'No matching indicator' }) {
  if (!indicators.length) return <span className="data-source">{empty}</span>

  const summaries = [...new Map(indicators.map(item =>
    [item.provider + ':' + item.kind, item])).values()]

  return (
    <div style={{ overflowWrap: 'anywhere' }}>
      {summaries.map(item => (
        <div key={item.provider + ':' + item.kind}>
          <span className={'dns-status-badge ' +
            (item.kind.startsWith('waf_') ? 'dns-unknown' : 'dns-unverified')}>
            {item.provider}
          </span>
          <small className="data-source"> {DELIVERY_LABELS[item.kind]}</small>
        </div>
      ))}
      <details>
        <summary>Evidence ({indicators.length})</summary>
        {indicators.map((item, index) => (
          <div key={index} className="data-source" style={{ marginTop: '6px' }}>
            <strong>{item.subject}</strong> · {item.source}
            {item.recordType && ' (' + item.recordType + ')'}: {item.value}
            {item.status && ' · ' + item.status.replaceAll('_', ' ')}
            {item.status === 'potential_dangling' && ' — target missing'}
          </div>
        ))}
      </details>
    </div>
  )
}
