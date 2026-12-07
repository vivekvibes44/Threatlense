import { ApiStatus } from '../components/common/ApiStatus'
import { useCurrentUser } from '../hooks/useAuth'

export function DashboardPage() {
  const { data: user } = useCurrentUser()

  return (
    <section>
      <h1 className="text-2xl font-semibold tracking-tight">Dashboard</h1>
      <p className="mt-1 text-slate-400">Welcome back, {user?.username}.</p>

      <div className="mt-6 rounded-lg border border-slate-800 bg-slate-900 p-4">
        <h2 className="mb-2 text-sm font-medium uppercase tracking-wide text-slate-400">
          System
        </h2>
        <ApiStatus />
      </div>

      <p className="mt-6 text-sm text-slate-500">
        Security metrics will appear here once events are being collected.
      </p>
    </section>
  )
}