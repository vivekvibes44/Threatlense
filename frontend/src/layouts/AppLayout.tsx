import { NavLink, Outlet } from 'react-router'

import { AssistantWidget } from '../components/AssistantWidget'

import { useCurrentUser, useLogout } from '../hooks/useAuth'
import { useLiveUpdates } from '../hooks/useLiveUpdates'
import { useLiveStore } from '../store/live'
import { ROLE_LABELS } from '../utils/roles'

interface NavItem { to: string; label: string; end?: boolean; adminOnly?: boolean }

const NAV_ITEMS: NavItem[] = [
  { to: '/', label: 'Dashboard', end: true },
  { to: '/simulator', label: 'Simulator' },
  { to: '/events', label: 'Live events' },
  { to: '/alerts', label: 'Alerts' },
  { to: '/incidents', label: 'Incidents' },
  { to: '/threat-intel', label: 'Threat intel' },
  { to: '/detection', label: 'Incident Detection' },
  { to: '/users', label: 'Users', adminOnly: true },
  { to: '/audit', label: 'Audit log', adminOnly: true },
]

const linkClass = ({ isActive }: { isActive: boolean }) =>
  `whitespace-nowrap rounded px-3 py-2 text-sm ${
    isActive ? 'bg-slate-800 text-white' : 'text-slate-400 hover:bg-slate-800 hover:text-white'
  }`

export function AppLayout() {
  useLiveUpdates()
  const { data: user } = useCurrentUser()
  const logout = useLogout()
  const connected = useLiveStore((state) => state.connected)
  const items = NAV_ITEMS.filter((item) => !item.adminOnly || user?.role === 'administrator')

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="hidden w-56 shrink-0 border-r border-slate-800 bg-slate-900 p-4 md:block">
        <div className="mb-6 text-lg font-semibold tracking-tight">ThreatLens AI</div>
        <nav aria-label="Main" className="flex flex-col gap-1">
          {items.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end} className={linkClass}>
              {item.label}
            </NavLink>
          ))}
        </nav>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <span className="text-lg font-semibold md:hidden">ThreatLens AI</span>
          <div className="ml-auto flex items-center gap-3 text-sm">
            <span className="flex items-center gap-1.5 text-xs text-slate-400">
              <span className={`h-2 w-2 rounded-full ${connected ? 'bg-emerald-400' : 'bg-slate-600'}`} />
              {connected ? 'Live' : 'Offline'}
            </span>
            <span className="font-medium">{user?.username}</span>
            {user && (
              <span className="rounded bg-slate-800 px-2 py-0.5 text-xs uppercase tracking-wide text-slate-300">
                {ROLE_LABELS[user.role]}
              </span>
            )}
            <button
              type="button"
              onClick={() => logout.mutate()}
              disabled={logout.isPending}
              className="rounded border border-slate-700 px-3 py-1 hover:bg-slate-800 disabled:opacity-50"
            >
              Sign out
            </button>
          </div>
        </header>

        <nav aria-label="Mobile" className="flex gap-1 overflow-x-auto border-b border-slate-800 px-2 py-2 md:hidden">
          {items.map((item) => (
            <NavLink key={item.to} to={item.to} end={item.end} className={linkClass}>
              {item.label}
            </NavLink>
          ))}
        </nav>

        <main className="flex-1 p-4 pb-20 md:p-6 md:pb-20">
          <Outlet />
          <AssistantWidget />
        </main>
      </div>
    </div>
  )
}