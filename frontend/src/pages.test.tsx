import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AxiosError, type AxiosResponse } from 'axios'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import App from './App'
import { errorMessage, timeAgo } from './components/ui'
import { fetchCurrentUser } from './services/auth'
import { eventsApi, usersApi } from './services/extra'
import { fetchHealth } from './services/health'
import {
  alertsApi, assistantApi, dashboardApi, incidentsApi, investigationsApi, mitreApi, responseApi,
} from './services/threatlens'
import { renderWithProviders } from './test/renderWithProviders'
import type { Alert, IncidentDetail, ResponseAction, SecurityEvent } from './types/api'
import type { User } from './types/user'

vi.mock('./hooks/useLiveUpdates', () => ({ useLiveUpdates: () => undefined }))
vi.mock('./services/health', () => ({ fetchHealth: vi.fn() }))
vi.mock('./services/auth', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./services/auth')>()
  return { ...actual, fetchCurrentUser: vi.fn(), login: vi.fn(), logout: vi.fn() }
})
vi.mock('./services/extra', () => ({
  eventsApi: { list: vi.fn(), get: vi.fn() },
  usersApi: { list: vi.fn(), create: vi.fn() },
}))
vi.mock('./services/threatlens', () => ({
  dashboardApi: { summary: vi.fn(), timeline: vi.fn(), trends: vi.fn(), activity: vi.fn() },
  alertsApi: { list: vi.fn(), get: vi.fn(), setStatus: vi.fn(), confirm: vi.fn(), enrich: vi.fn() },
  incidentsApi: { list: vi.fn(), get: vi.fn(), update: vi.fn() },
  investigationsApi: { open: vi.fn(), get: vi.fn(), update: vi.fn(), addNote: vi.fn(), addEvidence: vi.fn(), timeline: vi.fn() },
  responseApi: { list: vi.fn(), propose: vi.fn(), approve: vi.fn(), reject: vi.fn() },
  assistantApi: { status: vi.fn(), run: vi.fn() },
  mitreApi: { overview: vi.fn() },
  threatIntelApi: { status: vi.fn(), indicators: vi.fn(), lookup: vi.fn() },
  detectionApi: { rules: vi.fn(), updateRule: vi.fn() },
  anomalyApi: { status: vi.fn(), models: vi.fn(), train: vi.fn(), activate: vi.fn(), evaluate: vi.fn() },
  simulationApi: { scenarios: vi.fn(), list: vi.fn(), start: vi.fn(), stop: vi.fn() },
  auditApi: { list: vi.fn() },
}))

const NOW = new Date().toISOString()
const page = <T,>(items: T[]) => ({ items, total: items.length, limit: 50, offset: 0 })

const admin: User = { id: 1, username: 'boss', role: 'administrator', is_active: true, created_at: NOW }
const analyst: User = { id: 2, username: 'nina', role: 'analyst', is_active: true, created_at: NOW }

const alert: Alert = {
  id: 7, title: 'Brute-force login attempts from 203.0.113.7', description: 'Eight failed logins.',
  severity: 'high', source_type: 'rule', rule_key: 'brute_force_login', status: 'new', score: 0.9,
  source_ip: '203.0.113.7', destination_ip: '10.0.0.5', username: 'admin', asset_id: 'srv-web-01',
  first_event_at: NOW, last_event_at: NOW, event_count: 8, mitre_techniques: ['T1110'],
  analyst_confirmed: false, analyst_confirmed_at: null, created_at: NOW, updated_at: NOW, incident_id: 3,
}

const event: SecurityEvent = {
  id: 11, event_type: 'login_failure', event_category: 'authentication', timestamp: NOW, ingested_at: NOW,
  source_ip: '203.0.113.7', destination_ip: '10.0.0.5', source_port: 51000, destination_port: 22,
  username: 'admin', asset_id: 'srv-web-01', action: null, status: 'failure', severity: 'info', normalized_details: null,
}

const incident: IncidentDetail = {
  id: 3, title: 'Brute-force login attempts from 203.0.113.7', description: '1 alert(s).',
  severity: 'high', status: 'open', first_observed_at: NOW, last_observed_at: NOW, assigned_to_user_id: null,
  source_ips: ['203.0.113.7'], destination_ips: ['10.0.0.5'], affected_users: ['admin'],
  affected_assets: ['srv-web-01'], mitre_techniques: ['T1110'],
  correlation_reasons: ['Same source address as an earlier alert'],
  created_at: NOW, updated_at: NOW, alert_count: 1, alerts: [alert], observed_mitre: [], investigation_id: null,
}

const action = (overrides: Partial<ResponseAction> = {}): ResponseAction => ({
  id: 1, incident_id: 3, action_type: 'block_ip', target: '203.0.113.7', reason: 'Block the attacker',
  status: 'pending_approval', proposed_by_username: 'nina', proposed_at: NOW, decided_by_username: null,
  decided_at: null, decision_comment: null, executed_at: null, execution_result: null, ...overrides,
})

function setupIncident(user: User, actions: ResponseAction[] = []) {
  vi.mocked(fetchCurrentUser).mockResolvedValue(user)
  vi.mocked(incidentsApi.get).mockResolvedValue(incident)
  vi.mocked(responseApi.list).mockResolvedValue(page(actions))
  vi.mocked(assistantApi.status).mockResolvedValue({
    enabled: false, provider: null, model: null, reason: 'disabled by default', data_notice: '',
  })
  vi.mocked(mitreApi.overview).mockResolvedValue({ source: {}, tactics: [], techniques: [] })
}

beforeEach(() => {
  vi.resetAllMocks()
  vi.mocked(fetchHealth).mockResolvedValue({ status: 'ok', service: 'ThreatLens AI' })
})

describe('pages', () => {
  it('shows the dashboard figures and an empty-state hint', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(analyst)
    vi.mocked(dashboardApi.summary).mockResolvedValue({
      total_events: 0, events_by_category: {}, total_alerts: 0, open_alerts: 0, open_alerts_by_severity: {},
      critical_alerts: 0, high_alerts: 0, open_incidents: 0, active_simulations: 0,
      threat_intel_matches: 0, ml_anomalies: 0, pending_response_actions: 0,
    })
    vi.mocked(dashboardApi.timeline).mockResolvedValue([])
    vi.mocked(dashboardApi.trends).mockResolvedValue([])
    vi.mocked(dashboardApi.activity).mockResolvedValue([])

    renderWithProviders(<App />, { route: '/' })

    expect(await screen.findByText(/no events yet/i)).toBeInTheDocument()
    expect(screen.getByText('Open incidents')).toBeInTheDocument()
  })

  it('lists alerts and filters by severity', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(analyst)
    vi.mocked(alertsApi.list).mockResolvedValue(page([alert]))
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/alerts' })

    const link = await screen.findByRole('link', { name: /brute-force login attempts/i })
    expect(link).toHaveAttribute('href', '/alerts/7')
    await user.selectOptions(screen.getByLabelText('Severity'), 'critical')
    await waitFor(() =>
      expect(alertsApi.list).toHaveBeenLastCalledWith(expect.objectContaining({ severity: 'critical', offset: 0 })),
    )
  })

  it('lists events and filters by type', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(analyst)
    vi.mocked(eventsApi.list).mockResolvedValue(page([event]))
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/events' })

    expect(await screen.findByRole('cell', { name: 'login failure' })).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Event type'), 'file_access')
    await waitFor(() =>
      expect(eventsApi.list).toHaveBeenLastCalledWith(expect.objectContaining({ event_type: 'file_access' })),
    )
  })

  it('shows why alerts were grouped, lets an analyst open an investigation, and explains the assistant is off', async () => {
    setupIncident(analyst)
    vi.mocked(investigationsApi.open).mockResolvedValue({} as never)
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/incidents/3' })

    expect(await screen.findByText(/same source address/i)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: /open ai assistant/i }))
    expect(await screen.findByText(/the assistant is off/i)).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: /open investigation/i }))
    expect(investigationsApi.open).toHaveBeenCalledWith(3)
  })

  it('does not let the person who proposed an action approve it', async () => {
    setupIncident(analyst, [action()])

    renderWithProviders(<App />, { route: '/incidents/3' })

    expect(await screen.findByRole('button', { name: 'Approve' })).toBeDisabled()
    expect(screen.getByText(/someone else must approve/i)).toBeInTheDocument()
  })

  it('lets another user approve a pending action', async () => {
    setupIncident(admin, [action()])
    vi.mocked(responseApi.approve).mockResolvedValue(action({ status: 'executed' }))
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/incidents/3' })
    await user.click(await screen.findByRole('button', { name: 'Approve' }))

    await waitFor(() => expect(responseApi.approve).toHaveBeenCalledWith(1, ''))
  })

  it('proposes a response for a target that belongs to the incident', async () => {
    setupIncident(analyst)
    vi.mocked(responseApi.propose).mockResolvedValue(action())
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/incidents/3' })
    await user.selectOptions(await screen.findByLabelText(/target/i), '203.0.113.7')
    await user.type(screen.getByLabelText('Reason'), 'Block the attacker')
    await user.click(screen.getByRole('button', { name: /propose action/i }))

    await waitFor(() =>
      expect(responseApi.propose).toHaveBeenCalledWith({
        incident_id: 3, action_type: 'block_ip', target: '203.0.113.7', reason: 'Block the attacker',
      }),
    )
  })

  it('lets an administrator create an analyst account', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(admin)
    vi.mocked(usersApi.list).mockResolvedValue([admin])
    vi.mocked(usersApi.create).mockResolvedValue(analyst)
    const user = userEvent.setup()

    renderWithProviders(<App />, { route: '/users' })
    await user.type(await screen.findByLabelText('Username'), 'nina')
    await user.type(screen.getByLabelText(/^password/i), 'another-long-password')
    await user.click(screen.getByRole('button', { name: /create user/i }))

    await waitFor(() =>
      expect(usersApi.create).toHaveBeenCalledWith({
        username: 'nina', password: 'another-long-password', role: 'analyst',
      }),
    )
  })

  it('hides administrator pages from analysts', async () => {
    vi.mocked(fetchCurrentUser).mockResolvedValue(analyst)

    renderWithProviders(<App />, { route: '/audit' })

    expect(await screen.findByText(/administrators only/i)).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Users' })).not.toBeInTheDocument()
  })
})

describe('helpers', () => {
  it('turns API errors into readable messages', () => {
    const withResponse = (data: unknown, status: number) =>
      new AxiosError('failed', 'ERR_BAD_REQUEST', undefined, undefined, { status, data } as AxiosResponse)

    expect(errorMessage(withResponse({ detail: 'Not allowed here' }, 409))).toBe('Not allowed here')
    expect(errorMessage(withResponse({ detail: [{ msg: 'Field required' }] }, 422))).toBe('Field required')
    expect(errorMessage(new AxiosError('Network Error'))).toBe('Cannot reach the server.')
    expect(errorMessage(new Error('boom'))).toBe('boom')
  })

  it('describes how long ago something happened', () => {
    expect(timeAgo(null)).toBe('—')
    expect(timeAgo(new Date(Date.now() - 120_000).toISOString())).toBe('2m ago')
    expect(timeAgo(new Date(Date.now() - 3 * 3_600_000).toISOString())).toBe('3h ago')
  })
})