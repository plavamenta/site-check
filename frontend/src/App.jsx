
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
import WebSecurity from './pages/WebSecurity'
import ClientSide from './pages/ClientSide'

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Home />} />

        <Route path="/scan/:domain" element={<Dashboard />}>
          <Route index element={<Navigate to="general" replace />} />
          <Route path="general" element={<GeneralInfo />} />
          <Route path="discovery" element={<InfrastructureDiscovery />}/>
          <Route path="reputation" element={<Reputation />} />
          <Route path="web-security" element={<WebSecurity />} />
          <Route path="client-side" element={<ClientSide />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
