import { lazy } from 'react'
import { Routes, Route, Navigate } from 'react-router'
import Home from './pages/Home'
import Dashboard from './pages/Dashboard'
import LazySection from './components/shared/LazySection'
import NotFound from './pages/NotFound'

// A separate module per analysis tab. Keep the navigation shell and Home
// eager; each tab's first render requests only its own code and dependencies.
const InvestigationSummary = lazy(() => import('./pages/InvestigationSummary'))
const Documentation = lazy(() => import('./pages/Documentation'))
const ReportBuilder = lazy(() => import('./pages/ReportBuilder'))
const GeneralInfo = lazy(() => import('./pages/GeneralInfo'))
const NetworkIntelligence = lazy(() => import('./pages/NetworkIntelligence'))
const InfrastructureDiscovery = lazy(() => import('./pages/InfrastructureDiscovery'))
const Reputation = lazy(() => import('./pages/Reputation'))
const ServerSide = lazy(() => import('./pages/ServerSide'))
const ClientSide = lazy(() => import('./pages/ClientSide'))
const ThreatHunting = lazy(() => import('./pages/ThreatHunting'))
const SampleReport = lazy(() => import('./pages/SampleReport'))

function section(Page) {
  return <LazySection><Page /></LazySection>
}

export default function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/sample" element={section(SampleReport)} />

      <Route path="/scan/:domain" element={<Dashboard />}>
        <Route index element={<Navigate to="summary" replace />} />
        <Route path="summary" element={section(InvestigationSummary)} />
        <Route path="documentation" element={section(Documentation)} />
        <Route path="report" element={section(ReportBuilder)} />
        <Route path="general" element={section(GeneralInfo)} />
        <Route path="network" element={section(NetworkIntelligence)} />
        <Route path="discovery" element={section(InfrastructureDiscovery)} />
        <Route path="reputation" element={section(Reputation)} />
        <Route path="server-side" element={section(ServerSide)} />
        <Route path="client-side" element={section(ClientSide)} />
        <Route path="threat-hunting" element={section(ThreatHunting)} />
      </Route>

      <Route path="*" element={<NotFound />} />
    </Routes>
  )
}
