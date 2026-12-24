
import {
  BrowserRouter,
  Routes,
  Route,
  Navigate
} from 'react-router'

import Home from './pages/Home'
import Dashboard from './pages/Dashboard'
import GeneralInfo from './pages/GeneralInfo'
import InfrastructureDiscovery from './pages/InfrastructureDiscovery'
import Reputation from './pages/Reputation'
import ServerSide from './pages/ServerSide'
import ClientSide from './pages/ClientSide'
import NetworkIntelligence from './pages/NetworkIntelligence'
import ThreatHunting from './pages/ThreatHunting'

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Home />} />

        <Route path="/scan/:domain" element={<Dashboard />}>
          <Route index element={<Navigate to="general" replace />} />
          <Route path="general" element={<GeneralInfo />} />
          <Route path="network" element={<NetworkIntelligence />} />
          <Route path="discovery" element={<InfrastructureDiscovery />}/>
          <Route path="reputation" element={<Reputation />} />
          <Route path="server-side" element={<ServerSide />} />
          <Route path="client-side" element={<ClientSide />} />
          <Route path="threat-hunting" element={<ThreatHunting />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
