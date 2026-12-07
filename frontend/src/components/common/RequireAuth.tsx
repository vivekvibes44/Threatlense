import { Navigate, Outlet, useLocation } from 'react-router'

import { useCurrentUser } from '../../hooks/useAuth'
import { LoadingScreen } from './LoadingScreen'

/** Layout route: renders its child routes only for a signed-in user. */
export function RequireAuth() {
  const { data: user, isPending, isError, refetch } = useCurrentUser()
  const location = useLocation()

  if (isPending) {
    return <LoadingScreen />
  }

  if (isError) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 text-slate-200">
        <p>Cannot reach the ThreatLens server.</p>
        <button
          type="button"
          onClick={() => refetch()}
          className="rounded bg-slate-700 px-3 py-1.5 text-sm hover:bg-slate-600"
        >
          Try again
        </button>
      </div>
    )
  }

  if (!user) {
    // Remember where the visitor was going so login can send them back.
    return <Navigate to="/login" replace state={{ from: location }} />
  }

  return <Outlet />
}