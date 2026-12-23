import TargetURLPanel from '../shared/TargetURLPanel'

export default function SecurityTarget(props) {
  return (
    <TargetURLPanel
      {...props}
      scopeNotice="This section focuses on server-side HTTP responses. JavaScript-generated cookies, client-side redirects and other dynamic browser behavior will be covered under Client-Side Analysis."
    />
  )
}