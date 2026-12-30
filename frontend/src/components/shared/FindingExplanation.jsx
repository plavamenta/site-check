import { explainFinding } from '../../utils/findingExplanations'

// Backend advice that names the exact values observed.
const SPECIFIC = /^(Meet the prefix requirements|Emit each attribute once):/

export default function FindingExplanation({ finding, label = 'Risk, exceptions and fix' }) {
  const { risk, fine, fix } = explainFinding(finding)
  return <details className="sitecheck-finding-details">
    <summary>{label}</summary>
    <dl>
      <dt>Risk</dt><dd>{risk}</dd>
      <dt>When it is not a problem</dt><dd>{fine}</dd>
      <dt>How to fix</dt><dd>{fix}{SPECIFIC.test(finding.recommendation || '') && <small className="data-source finding-specific">{finding.recommendation}</small>}</dd>
      {finding.limitation && <><dt>Not verified</dt><dd>{finding.limitation}</dd></>}
    </dl>
  </details>
}
