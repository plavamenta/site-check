const states = {
  deny_all: 'Deny all', source_list: 'Source list',
  not_restricted: 'No restriction here', review: 'Review'
}

export default function CSPDetails({ groups }) {
  if (!groups) return null
  return <section className="web-policy-detail">
    <h4>Content Security Policy — directive analysis</h4>
    <p className="panel-description">Each policy is shown separately. Enforced policies apply together; report-only policies do not block content. Navigation directives do not inherit default-src.</p>
    {groups.map(group => <div className="web-policy-group" key={group.mode}>
      <h5>{group.mode === 'enforce' ? 'Enforced CSP' : 'Report-only CSP'} · {group.policy_count} {group.policy_count === 1 ? 'policy' : 'policies'}</h5>
      {!group.header_present && <p className="pending">Header not observed.</p>}
      {group.header_present && !group.policy_count && <p className="web-review">No recognizable directives.</p>}
      {group.duplicate_directives && <p className="web-review">Duplicate directives observed; first occurrence wins.</p>}
      {group.policies.map((policy, index) => <details key={index} open={group.mode === 'enforce' && index === 0} className="web-policy-group">
        <summary>Policy {index + 1}{group.mode === 'report_only' ? ' — reporting only' : ''}</summary>
        <div className="sitecheck-compact-table"><table>
          <thead><tr><th>Directive</th><th>Source directive</th><th>Observation</th><th>Sources</th><th>Details</th></tr></thead>
          <tbody>{policy.directives.map(row => <tr key={row.directive}>
            <td className="web-cors-value">{row.directive}</td>
            <td className="web-cors-value">{row.effective_directive || '—'}{row.effective_directive && row.effective_directive !== row.directive ? ' (fallback)' : ''}</td>
            <td className={row.state === 'review' ? 'web-review' : 'web-unknown'}>{states[row.state] || row.state}</td>
            <td className="web-cors-value">{row.sources.length ? row.sources.join(' ') : row.effective_directive ? '(empty list)' : '—'}{row.sources_truncated ? ' …' : ''}</td>
            <td>{row.detail}</td>
          </tr>)}</tbody>
        </table></div>
      </details>)}
      {group.truncated && <p className="data-source">Only the first 20 policies are displayed.</p>}
    </div>)}
    <p className="data-source">Selected directive checks, not a browser simulation or XSS audit. Nonce/hash payloads are masked in this matrix.</p>
  </section>
}
