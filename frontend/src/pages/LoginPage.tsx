import { useState, type FormEvent } from 'react'
import { isAxiosError } from 'axios'
import { Navigate, useLocation } from 'react-router'

import { LoadingScreen } from '../components/common/LoadingScreen'
import { useCurrentUser, useLogin } from '../hooks/useAuth'

interface LocationState {
  from?: { pathname?: string }
}

function describeLoginError(error: unknown): string {
  if (isAxiosError(error)) {
    if (error.response?.status === 401) {
      return 'Invalid username or password.'
    }
    if (error.response?.status === 429) {
      return 'Too many failed attempts. Please wait a few minutes and try again.'
    }
  }
  return 'Could not sign in. Check your connection and try again.'
}

export function LoginPage() {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const { data: currentUser, isPending } = useCurrentUser()
  const login = useLogin()
  const location = useLocation()
  const destination = (location.state as LocationState | null)?.from?.pathname ?? '/'

  if (isPending) {
    return <LoadingScreen />
  }
  if (currentUser) {
    return <Navigate to={destination} replace />
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    login.mutate(
      { username: username.trim(), password },
      { onError: () => setPassword('') },
    )
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-950 px-4 text-slate-100">
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-sm space-y-4 rounded-lg border border-slate-800 bg-slate-900 p-6"
      >
        <h1 className="text-xl font-semibold tracking-tight">Sign in</h1>

        <div className="space-y-1">
          <label htmlFor="username" className="text-sm text-slate-300">
            Username
          </label>
          <input
            id="username"
            name="username"
            type="text"
            autoComplete="username"
            maxLength={50}
            required
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="password" className="text-sm text-slate-300">
            Password
          </label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            maxLength={128}
            required
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            className="w-full rounded border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
          />
        </div>

        {login.isError && (
          <p role="alert" className="text-sm text-red-400">
            {describeLoginError(login.error)}
          </p>
        )}

        <button
          type="submit"
          disabled={login.isPending}
          className="w-full rounded bg-emerald-600 px-3 py-2 text-sm font-medium hover:bg-emerald-500 disabled:opacity-50"
        >
          {login.isPending ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </div>
  )
}