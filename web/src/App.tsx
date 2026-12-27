import { lazy } from 'react'
import { Navigate, Route, Routes } from 'react-router-dom'
import { ConfirmHost, Toaster } from './components/Feedback'
import { Layout } from './components/Layout'
import { Login } from './pages/Login'

const Dashboard = lazy(() => import('./pages/Dashboard'))
const Sites = lazy(() => import('./pages/Sites'))
const Nodes = lazy(() => import('./pages/Nodes'))
const Events = lazy(() => import('./pages/Events'))
const Policies = lazy(() => import('./pages/Policies'))
const Engines = lazy(() => import('./pages/Engines'))
const SettingsPage = lazy(() => import('./pages/Settings'))

export function App() {
  return (
    <>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route element={<Layout />}>
          <Route path="/dashboard" element={<Dashboard />} />
          <Route path="/sites" element={<Sites />} />
          <Route path="/nodes" element={<Nodes />} />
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
