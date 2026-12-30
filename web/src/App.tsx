import { Navigate, Route, Routes } from 'react-router-dom'
import { ConfirmHost, Toaster } from './components/Feedback'
import { Layout } from './components/Layout'
import { lazyPage } from './components/PageBoundary'
import { Login } from './pages/Login'

const Dashboard = lazyPage(() => import('./pages/Dashboard'))
const AITraffic = lazyPage(() => import('./pages/AITraffic'))
const Sites = lazyPage(() => import('./pages/Sites'))
const Nodes = lazyPage(() => import('./pages/Nodes'))
const AccessLogs = lazyPage(() => import('./pages/AccessLogs'))
const Events = lazyPage(() => import('./pages/Events'))
const Policies = lazyPage(() => import('./pages/Policies'))
const Engines = lazyPage(() => import('./pages/Engines'))
const SettingsPage = lazyPage(() => import('./pages/Settings'))

export function App() {
  return (
    <>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route element={<Layout />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/ai-traffic" element={<AITraffic />} />
          <Route path="/sites" element={<Sites />} />
          <Route path="/nodes" element={<Nodes />} />
          <Route path="/access-logs" element={<AccessLogs />} />
          <Route path="/events" element={<Events />} />
          <Route path="/policies" element={<Policies />} />
          <Route path="/engines" element={<Engines />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Route>
      </Routes>
      <ConfirmHost />
      <Toaster />
    </>
  )
}
