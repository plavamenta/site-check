export const ANALYSIS_TABS = [
  { to: 'general', label: 'Domain Intelligence' },
  { to: 'discovery', label: 'Infrastructure Discovery' },
  { to: 'network', label: 'Network Intelligence' },
  { to: 'reputation', label: 'Reputation' },
  { to: 'server-side', label: 'Server-Side Analysis' },
  { to: 'client-side', label: 'Client-Side Analysis' },
  { to: 'threat-hunting', label: 'Script Threat Hunting', child: true }
]
export const WORKSPACE_TABS = [
  { to: 'summary', label: 'Investigation Summary' }, ...ANALYSIS_TABS,
  { to: 'report', label: 'Generate Report' },
  { to: 'documentation', label: 'Documentation' }
]
export const URL_TABS = ['server-side', 'client-side', 'threat-hunting']
