
import {
  BrowserRouter,
  Routes,
  Route,
  Navigate
} from 'react-router'

import Home from './pages/Home'
import Dashboard from './pages/Dashboard'
import GeneralInfo from './pages/GeneralInfo'
import Reputation from './pages/Reputation'
import JavaScript from './pages/JavaScript'

function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Home />} />

        <Route path="/scan/:domain" element={<Dashboard />}>
          <Route index element={<Navigate to="general" replace />} />
          <Route path="general" element={<GeneralInfo />} />
          <Route path="reputation" element={<Reputation />} />
          <Route path="javascript" element={<JavaScript />} />
          <Route path="reputation" element={<Reputation />} />
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  )
}

export default App
