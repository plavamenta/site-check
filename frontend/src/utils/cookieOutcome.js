// What the cookie check found, shown beside the panel's "Completed" status.
export function cookieOutcome(report) {
  const total = report?.summary?.total
  if (!Number.isInteger(total)) return ''
  const unparsed = report.unparsed_count > 0 ? ' · ' + report.unparsed_count + ' unparsed' : ''
  if (!total) return 'No cookies in this response' + unparsed
  const review = report.summary.review
  return (review > 0 ? review + ' of ' + total + ' need review'
    : total + (total === 1 ? ' cookie' : ' cookies') + ', none flagged') + unparsed
}
