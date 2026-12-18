import { api } from './api'
import type {
  ActivityItem, Alert, AlertDetail, AnomalyStatus, AssistantResponse, AssistantStatus, AuditEntry,
  DashboardSummary, DetectionRule, Evidence, Incident, IncidentDetail, Indicator, InvestigationDetail,
  LookupResponse, MitreOverview, MLModel, Note, Page, ResponseAction, Scenario, SimulationRun,
  ThreatIntelStatus, TimelineBucket, TimelineItem, TrendPoint,
} from '../types/api'

type Params = Record<string, string | number | boolean | undefined | null>

function clean(params?: Params) {
  if (!params) return undefined
  return Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== ''))
}
async function get<R>(url: string, params?: Params): Promise<R> {
  return (await api.get<R>(url, { params: clean(params) })).data
}
async function post<R>(url: string, body?: unknown): Promise<R> {
  return (await api.post<R>(url, body ?? {})).data
}
async function patch<R>(url: string, body: unknown): Promise<R> {
  return (await api.patch<R>(url, body)).data
}

export const dashboardApi = {
  summary: () => get<DashboardSummary>('/dashboard/summary'),
  timeline: (minutes = 60, bucket = 5) =>
    get<TimelineBucket[]>('/dashboard/events-timeline', { minutes, bucket_minutes: bucket }),
  trends: (days = 14) => get<TrendPoint[]>('/dashboard/incident-trends', { days }),
  activity: (limit = 10) => get<ActivityItem[]>('/dashboard/recent-activity', { limit }),
}

export const simulationApi = {
  scenarios: () => get<Scenario[]>('/simulations/scenarios'),
  list: () => get<Page<SimulationRun>>('/simulations', { limit: 10 }),
  start: (body: Record<string, unknown>) => post<SimulationRun>('/simulations', body),
  stop: (id: number) => post<SimulationRun>(`/simulations/${id}/stop`),
}

export const alertsApi = {
  list: (params: Params) => get<Page<Alert>>('/alerts', params),
  get: (id: number) => get<AlertDetail>(`/alerts/${id}`),
  setStatus: (id: number, status: string) => patch<AlertDetail>(`/alerts/${id}/status`, { status }),
  confirm: (id: number) => post<AlertDetail>(`/alerts/${id}/confirm`),
  enrich: (id: number, include_external: boolean) =>
    post<AlertDetail>(`/alerts/${id}/enrich`, { include_external }),
}

export const incidentsApi = {
  list: (params: Params) => get<Page<Incident>>('/incidents', params),
  get: (id: number) => get<IncidentDetail>(`/incidents/${id}`),
  update: (id: number, body: { status?: string; assigned_to_user_id?: number | null }) =>
    patch<IncidentDetail>(`/incidents/${id}`, body),
}

export const investigationsApi = {
  open: (incident_id: number) => post<InvestigationDetail>('/investigations', { incident_id }),
  get: (id: number) => get<InvestigationDetail>(`/investigations/${id}`),
  update: (id: number, body: Record<string, unknown>) =>
    patch<InvestigationDetail>(`/investigations/${id}`, body),
  addNote: (id: number, body: Record<string, unknown>) => post<Note>(`/investigations/${id}/notes`, body),
  addEvidence: (id: number, body: Record<string, unknown>) =>
    post<Evidence>(`/investigations/${id}/evidence`, body),
  timeline: (id: number) => get<TimelineItem[]>(`/investigations/${id}/timeline`),
}

export const responseApi = {
  list: () => get<Page<ResponseAction>>('/response-actions', { limit: 200 }),
  propose: (body: Record<string, unknown>) => post<ResponseAction>('/response-actions', body),
  approve: (id: number, comment?: string) =>
    post<ResponseAction>(`/response-actions/${id}/approve`, { comment: comment || undefined }),
  reject: (id: number, comment?: string) =>
    post<ResponseAction>(`/response-actions/${id}/reject`, { comment: comment || undefined }),
}

export const threatIntelApi = {
  status: () => get<ThreatIntelStatus>('/threat-intelligence/status'),
  indicators: (params: Params) => get<Page<Indicator>>('/threat-intelligence/indicators', params),
  lookup: (value: string, include_external: boolean) =>
    get<LookupResponse>('/threat-intelligence/lookup', { value, include_external }),
}

export const mitreApi = { overview: () => get<MitreOverview>('/mitre') }

export const detectionApi = {
  rules: () => get<DetectionRule[]>('/detection-rules'),
  updateRule: (id: number, body: Record<string, unknown>) =>
    patch<DetectionRule>(`/detection-rules/${id}`, body),
}

export const anomalyApi = {
  status: () => get<AnomalyStatus>('/anomaly-detection/status'),
  models: () => get<MLModel[]>('/anomaly-detection/models'),
  train: (body: Record<string, unknown>) => post<MLModel>('/anomaly-detection/train', body),
  activate: (id: number) => post<MLModel>(`/anomaly-detection/models/${id}/activate`),
  evaluate: (id: number) => post<MLModel>(`/anomaly-detection/models/${id}/evaluate`),
}

export const assistantApi = {
  status: () => get<AssistantStatus>('/assistant/status'),
  run: (body: Record<string, unknown>) => post<AssistantResponse>('/assistant/tasks', body),
}

export const auditApi = { list: (params: Params) => get<Page<AuditEntry>>('/audit-logs', params) }