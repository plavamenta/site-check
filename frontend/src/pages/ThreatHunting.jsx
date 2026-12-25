import WorkspaceOverview from '../components/shared/WorkspaceOverview'
import { useParams } from 'react-router'

export default function ThreatHunting() {
  const { domain } = useParams()
  return (
    <div className="client-side-page">
      <WorkspaceOverview tab="threat-hunting" title="Script Threat Hunting Security Overview" target={domain}
        notice="Script inspection and threat hunting remain planned for a later release." />
    </div>
  )
}
