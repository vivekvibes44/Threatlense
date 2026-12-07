import { NavLink, Outlet } from 'react-router'

import { useCurrentUser, useLogout } from '../hooks/useAuth'
import { ROLE_LABELS } from '../utils/roles'

// Entries are added here as each page is built.
const NAV_ITEMS = [{ to: '/', label: 'Dashboard' }]

export function AppLayout() {
  const { data: user } = useCurrentUser()
  const logout = useLogout()

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="hidden w-56 shrink-0 border-r border-slate-800 bg-slate-900 p-4 md:block">
        <div className="mb-6 text-lg font-semibold tracking-tight">ThreatLens AI</div>
        <nav aria-label="Main" className="flex flex-col gap-1">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end
              className={({ isActive }) =>
                `rounded px-3 py-2 text-sm ${
                  isActive
                    ? 'bg-slate-800 text-white'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-white'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <span className="text-lg font-semibold md:hidden">ThreatLens AI</span>
          <div className="ml-auto flex items-center gap-3 text-sm">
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

        <main className="flex-1 p-4 md:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}