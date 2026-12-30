import React, { useEffect, useState, type FormEvent } from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, Link, Navigate, NavLink, Outlet, Route, Routes, useLocation } from 'react-router-dom'
import { ThemeProvider } from '@/app/providers/ThemeProvider'
import { AuthConsole } from '@/components/layout/AuthConsole'
import { ThemeToggle } from '@/components/ThemeToggle'
import { AuthMessage, Button, Icon, Logo, type IconName } from '@/components/ui'
import { ApprovalQueue } from '@/features/ApprovalQueue'
import {
  AgentsPage, AuditPage, DashboardPage, EventDetailPage, EventsPage, FindingDetailPage,
  FindingsPage, IncidentDetailPage, IncidentsPage, SettingsPage, SystemHealthPage, TaskDetailPage,
} from '@/features/pages'
import '@/styles/index.css'
import { AuthProvider, useAuth } from './AuthProvider'
import { installedApi, healthApi } from './api'

const navigation: [string, string, IconName][] = [
  ['/dashboard', 'Overview', 'grid'], ['/events', 'Events', 'network'],
  ['/incidents', 'Incidents', 'alert'], ['/agents', 'Agents', 'bot'],
  ['/findings', 'Findings', 'check'], ['/approvals', 'Approvals', 'shield'],
  ['/audit', 'Audit', 'list'], ['/system-health', 'Health', 'activity'], ['/settings', 'Settings', 'server'],
]

function Credentials({ setup = false }: { setup?: boolean }) {
  const { signIn, refresh } = useAuth()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const values = new FormData(event.currentTarget)
    const field = (name: string) => String(values.get(name) ?? '')
    const username = field('username').trim()
    const password = field('password')
    if (setup && password !== field('confirm')) {
      setError('The passwords must match.')
      return
    }
    setBusy(true)
    setError('')
    try {
      if (setup) {
        await installedApi.setup({ username, password, email: field('email'), setup_code: field('code').trim() })
        refresh()
      } else {
        await signIn(username, password)
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'The request failed.')
      setBusy(false)
    }
  }

  return <AuthConsole title={setup ? 'Create your administrator' : 'Sign in'}
    description={setup ? 'Use the setup code from the machine where you installed Intriqo.' : 'Sign in to your Intriqo console.'}>
    <form className="auth-form" onSubmit={submit} aria-busy={busy}>
      <label className="field-label">Username
        <input name="username" autoComplete="username" autoCapitalize="none" maxLength={128} required disabled={busy} />
      </label>
      {setup && <label className="field-label">Email address
        <input name="email" type="email" autoComplete="email" required disabled={busy} />
      </label>}
      <label className="field-label">Password
        <input name="password" type="password" autoComplete={setup ? 'new-password' : 'current-password'}
          minLength={setup ? 14 : undefined} maxLength={72} required disabled={busy} />
      </label>
      {setup && <>
        <label className="field-label">Confirm password
          <input name="confirm" type="password" autoComplete="new-password" required disabled={busy} />
        </label>
        <label className="field-label">Setup code
          <input name="code" type="password" autoComplete="off" required disabled={busy} />
        </label>
      </>}
      {error && <AuthMessage error>{error}</AuthMessage>}
      <Button className="auth-submit" type="submit" disabled={busy}>
        {busy ? 'Please wait…' : setup ? 'Create administrator' : 'Sign in'}
      </Button>
      {setup && error && <Button variant="secondary" type="button" onClick={refresh}>Check setup status</Button>}
    </form>
  </AuthConsole>
}

function InstalledHealth() {
  const [health, setHealth] = useState<{status: string, components: Record<string, string>}>()
  useEffect(() => {
    const controller = new AbortController()
    async function refresh() {
      try {
        const response = await healthApi.ready(controller.signal)
        if (!controller.signal.aborted) setHealth(response.monitoring)
      } catch {
        if (!controller.signal.aborted) setHealth({status: 'unavailable', components: {api: 'unreachable'}})
      }
    }
    void refresh()
    const timer = setInterval(refresh, 5000)
    return () => { controller.abort(); clearInterval(timer) }
  }, [])
  return <>
    <section className="panel" role="status">
      <h2>Monitoring · {health?.status ?? 'checking'}</h2>
      {health && <ul>{Object.entries(health.components).map(([name, state]) =>
        <li key={name}>{name} · <strong>{state}</strong></li>)}</ul>}
    </section>
    <SystemHealthPage />
  </>
}

function Workspace() {
  const { user, signOut } = useAuth()
  const { pathname } = useLocation()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => setMobileOpen(false), [pathname])

  async function logout() {
    try { await signOut() } catch { setError('Sign-out failed. Try again.') }
  }

  return <div className={`app-shell${mobileOpen ? ' mobile-nav-open' : ''}`}>
    <aside className="sidebar" aria-label="SOC navigation">
      <div className="sidebar-header"><Link to="/dashboard"><Logo /></Link></div>
      <nav className="sidebar-nav">
        {navigation.filter(([url]) => url !== '/approvals' || user?.role === 'ADMIN' || user?.role === 'ANALYST')
          .map(([url, label, icon]) => <NavLink key={url} to={url}
            className={({ isActive }) => `sidebar-link${isActive ? ' is-active' : ''}`}>
            <Icon name={icon} size={18} /><span>{label}</span>
          </NavLink>)}
      </nav>
      <div className="sidebar-bottom">
        <button type="button" className="sidebar-link sidebar-logout" onClick={logout}>
          <Icon name="logout" size={18} /> Sign out
        </button>
        {error && <AuthMessage error>{error}</AuthMessage>}
      </div>
    </aside>
    {mobileOpen && <button type="button" className="mobile-nav-backdrop" aria-label="Close navigation"
      onClick={() => setMobileOpen(false)} />}
    <div className="app-main">
      <header className="topbar">
        <button type="button" className="mobile-menu-button" aria-label="Open navigation"
          onClick={() => setMobileOpen(true)}><Icon name="menu" size={20} /></button>
        <div className="topbar-context"><strong>{navigation.find(([url]) =>
          pathname === url || pathname.startsWith(url + '/'))?.[1] ?? 'Workspace'}</strong></div>
        <div className="topbar-actions"><ThemeToggle /><span>{user?.username}</span></div>
      </header>
      <main className="app-content"><Outlet /></main>
    </div>
  </div>
}

function ConsoleRoutes() {
  const { status, refresh } = useAuth()
  const { pathname } = useLocation()
  if (status === 'loading') return <div className="route-loading" role="status">Checking installation…</div>
  if (status === 'unavailable') return <AuthConsole title="Console unavailable">
    <Button type="button" onClick={refresh}>Retry</Button>
  </AuthConsole>
  if (status === 'setup') return pathname === '/setup' ? <Credentials key="setup" setup /> : <Navigate to="/setup" replace />
  if (status === 'anonymous') return pathname === '/login' ? <Credentials key="login" /> : <Navigate to="/login" replace />

  return <Routes>
    <Route element={<ThemeProvider><Workspace /></ThemeProvider>}>
      <Route path="/dashboard" element={<DashboardPage />} />
      <Route path="/events" element={<EventsPage />} />
      <Route path="/events/:eventId" element={<EventDetailPage />} />
      <Route path="/incidents" element={<IncidentsPage />} />
      <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
      <Route path="/agents" element={<AgentsPage />} />
      <Route path="/tasks/:taskId" element={<TaskDetailPage />} />
      <Route path="/findings" element={<FindingsPage />} />
      <Route path="/findings/:findingId" element={<FindingDetailPage />} />
      <Route path="/approvals" element={<ApprovalQueue />} />
      <Route path="/audit" element={<AuditPage />} />
      <Route path="/system-health" element={<InstalledHealth />} />
      <Route path="/settings" element={<SettingsPage />} />
      <Route path="/detections" element={<Navigate to="/events" replace />} />
      <Route path="*" element={<Navigate to="/dashboard" replace />} />
    </Route>
  </Routes>
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode><BrowserRouter><AuthProvider><ConsoleRoutes /></AuthProvider></BrowserRouter></React.StrictMode>,
)
