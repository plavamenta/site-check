import { Link } from 'react-router'
import { isHostname } from '../../utils/analysisTarget'

export default function OpenAnalysisLink({ hostname }) {
  if (!isHostname(hostname)) return null
  return (
    <Link className="open-analysis-link" to={'/scan/' + encodeURIComponent(hostname) + '/general'}
      target="_blank" rel="noopener noreferrer"
      aria-label={`Open analysis for ${hostname} (new tab)`}>
      Open analysis ↗
    </Link>
  )
}
