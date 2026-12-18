import type { Dict, Page, SecurityEvent } from '../types/api'
import type { User } from '../types/user'
import { api } from './api'

export interface EventDetail extends SecurityEvent {
  raw_event: Dict
  alerts: { id: number; title: string; severity: string; status: string; source_type: string }[]
}

type Params = Record<string, string | number | boolean | undefined>
const clean = (params: Params) =>
  Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined && v !== ''))

export const eventsApi = {
  list: async (params: Params) => (await api.get<Page<SecurityEvent>>('/events', { params: clean(params) })).data,
  get: async (id: number) => (await api.get<EventDetail>(`/events/${id}`)).data,
}

export const usersApi = {
  list: async () => (await api.get<User[]>('/users')).data,
  create: async (body: { username: string; password: string; role: string }) =>
    (await api.post<User>('/users', body)).data,
}