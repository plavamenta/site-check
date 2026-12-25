export default function BlockedResponseHeaders({ report }) {
  return (
    <>
      <p className="web-review" role="note">
        HTTP 403 — access refused. These headers belong only to the received
        forbidden response, not the original page. They are not evaluated as
        normal page security headers or included in the security findings.
      </p>
      <p className="data-source">
        Response URL: <span className="web-cors-value">{report.url}</span>
        {' · '}{report.total_fields} received header {report.total_fields === 1 ? 'field' : 'fields'}
      </p>
      {report.fields.length > 0 ? (
        <div className="sitecheck-compact-table">
          <table className="web-blocked-headers-table">
            <thead><tr><th>Received header</th><th>Observed value</th></tr></thead>
            <tbody>
              {report.fields.map((field, index) => (
                <tr key={index}>
                  <td className="web-cors-value">{field.name}</td>
                  <td className="web-header-value">
                    {field.value === null
                      ? <span className="web-unknown">Value withheld (potentially sensitive)</span>
                      : <>{field.value || '(empty value)'}{field.truncated && ' … (truncated)'}</>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : <p className="pending">No header fields were collected from the 403 response.</p>}
      {report.truncated && <p className="data-source">Only the first {report.fields.length} received header fields are displayed.</p>}
    </>
  )
}
