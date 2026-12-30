import { STATUS_LABELS } from '../../utils/analysisStatus'

const paths = {
  observed: <><circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/></>,
  partial: <><path d="M10.3 4.5 2.7 18a1.5 1.5 0 0 0 1.3 2h16a1.5 1.5 0 0 0 1.3-2L13.7 4.5a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4m0 3v.1"/></>,
  no_data: <><circle cx="10" cy="10" r="6.5"/><path d="m15 15 5 5M8 8l4 4m0-4-4 4"/></>,
  unavailable: <><path d="m3 3 18 18M5 17a4 4 0 0 1 0-8m4-4a7 7 0 0 1 11 6 4 4 0 0 1-1 7M5 18h10"/></>,
  blocked: <><path d="M12 3 3.5 7v5c0 5 4 8 8.5 10 4.5-2 8.5-5 8.5-10V7Z"/><path d="M12 8v5m0 3v.1"/></>,
  rate_limited: <><circle cx="12" cy="12" r="9"/><path d="M12 6v6l-4 3"/></>,
  error: <><circle cx="12" cy="12" r="9"/><path d="m9 9 6 6m0-6-6 6"/></>,
  checking: <path d="M21 12a9 9 0 1 1-9-9"/>,
  not_checked: <circle cx="12" cy="12" r="9" strokeDasharray="3 3"/>,
  started: <><circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18Z" fill="currentColor"/></>,
  not_available: <><circle cx="12" cy="12" r="9"/><path d="M8 12h8"/></>
}

export default function StatusMark({ status = 'not_checked', cached, iconOnly = false, label: custom }) {
  const label = custom || STATUS_LABELS[status] || STATUS_LABELS.not_checked
  return <span className={'status-mark status-mark-' + status} title={label + (cached === true ? ' · Cached' : '')}>
    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{paths[status] || paths.not_checked}</svg>
    {iconOnly ? <span className="dashboard-sr-only">{label}</span> : <span>{label}</span>}
    {!iconOnly && cached === true && <small className="status-cached">Cached</small>}
  </span>
}
