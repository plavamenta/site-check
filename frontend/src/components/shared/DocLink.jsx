import { Link, useLocation, useParams } from 'react-router'
export default function DocLink({ anchor, label }) {
  const { domain } = useParams()
  const { state } = useLocation()
  if (!anchor || !domain) return null
  return <Link className="panel-doc-link" to={'/scan/' + encodeURIComponent(domain) + '/documentation#doc-' + anchor}
    state={state} aria-label={'Documentation: ' + (label || anchor)} title={'Documentation: ' + (label || anchor)}>
    <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"><circle cx="10" cy="10" r="8"/><path d="M10 9v5m0-8v.1" strokeLinecap="round"/></svg>
  </Link>
}
