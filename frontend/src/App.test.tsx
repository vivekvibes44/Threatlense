import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import App from './App'
import { fetchCurrentUser, login, logout } from './services/auth'
import { fetchHealth } from './services/health'
import { renderWithProviders } from './test/renderWithProviders'
import type { User } from './types/user'

// Replace the network-facing functions with fakes; keep everything else real.
vi.mock('./services/auth', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./services/auth')>()
  return { ...actual, fetchCurrentUser: vi.fn(), login: vi.fn(), logout: vi.fn() }
})
vi.mock('./services/health', () => ({ fetchHealth: vi.fn() }))
vi.mock('./hooks/useLiveUpdates', () => ({ useLiveUpdates: () => undefined }))
vi.mock('./services/threatlens', () => ({
  dashboardApi: {
    summary: () =>
      Promise.resolve({
        total_events: 0, events_by_category: {}, total_alerts: 0, open_alerts: 0, open_alerts_by_severity: {},
        critical_alerts: 0, high_alerts: 0, open_incidents: 0, active_simulations: 0,
        threat_intel_matches: 0, ml_anomalies: 0, pending_response_actions: 0,
      }),
    timeline: () => Promise.resolve([]),
    trends: () => Promise.resolve([]),
    activity: () => Promise.resolve([]),
  },
}))

const analyst: User = {
  id: 2,
  username: 'nina',
  role: 'analyst',
  is_active: true,
  created_at: '2026-12-01T10:00:00Z',
}

beforeEach(() => {
  vi.resetAllMocks()
  vi.mocked(fetchHealth).mockResolvedValue({ status: 'ok', service: 'ThreatLens AI' })
})

describe('authentication and routing', () => {
  it('redirects an anonymous visitor to the login page', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(null)

    renderWithProviders(<App />, { route: '/' })

    expect(await screen.findByRole('heading', { name: /sign in/i })).toBeInTheDocument()
  })

  it('shows the dashboard, name and role to a signed-in user', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(analyst)

    renderWithProviders(<App />, { route: '/' })

    expect(await screen.findByRole('heading', { name: /dashboard/i })).toBeInTheDocument()
    expect(screen.getByText('nina')).toBeInTheDocument()
    expect(screen.getByText('Security Analyst')).toBeInTheDocument()
  })

  it('sends a signed-in user away from the login page', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(analyst)

    renderWithProviders(<App />, { route: '/login' })

    expect(await screen.findByRole('heading', { name: /dashboard/i })).toBeInTheDocument()
  })

  it('logs in with the entered credentials and opens the dashboard', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(null)
    vi.mocked(login).mockResolvedValue(analyst)
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/login' })
    await user.type(await screen.findByLabelText(/username/i), 'nina')
    await user.type(screen.getByLabelText(/^password$/i), 'a-long-password-1')
    await user.click(screen.getByRole('button', { name: /sign in/i }))

    expect(await screen.findByRole('heading', { name: /dashboard/i })).toBeInTheDocument()
    expect(login).toHaveBeenCalledWith('nina', 'a-long-password-1')
  })

  it('shows an error when the credentials are rejected', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(null)
    vi.mocked(login).mockRejectedValue(
      new AxiosError('Request failed', 'ERR_BAD_REQUEST', undefined, undefined, {
        status: 401,
      } as AxiosResponse),
    )
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/login' })
    await user.type(await screen.findByLabelText(/username/i), 'nina')
    await user.type(screen.getByLabelText(/^password$/i), 'wrong-password-1')
    await user.click(screen.getByRole('button', { name: /sign in/i }))

    expect(await screen.findByRole('alert')).toHaveTextContent(/invalid username or password/i)
    expect(screen.getByRole('heading', { name: /sign in/i })).toBeInTheDocument()
  })

  it('tells the user when there were too many attempts', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(null)
    vi.mocked(login).mockRejectedValue(
      new AxiosError('Request failed', 'ERR_BAD_REQUEST', undefined, undefined, {
        status: 429,
      } as AxiosResponse),
    )
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/login' })
    await user.type(await screen.findByLabelText(/username/i), 'nina')
    await user.type(screen.getByLabelText(/^password$/i), 'a-long-password-1')
    await user.click(screen.getByRole('button', { name: /sign in/i }))

    expect(await screen.findByRole('alert')).toHaveTextContent(/too many failed attempts/i)
  })

  it('signs out and returns to the login page', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(analyst)
    vi.mocked(logout).mockResolvedValue(undefined)
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/' })
    await user.click(await screen.findByRole('button', { name: /sign out/i }))

    expect(await screen.findByRole('heading', { name: /sign in/i })).toBeInTheDocument()
    expect(logout).toHaveBeenCalled()
  })
})