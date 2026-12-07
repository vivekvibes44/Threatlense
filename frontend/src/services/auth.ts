import type { User } from '../types/user'
import { api } from './api'

export const CURRENT_USER_QUERY_KEY = ['auth', 'me'] as const

export async function login(username: string, password: string): Promise<User> {
  const { data } = await api.post<User>('/auth/login', { username, password })
  return data
}

export async function logout(): Promise<void> {
  await api.post('/auth/logout')
}

/** The signed-in user, or null when nobody is signed in (HTTP 401). */
export async function fetchCurrentUser(): Promise<User | null> {
  const response = await api.get<User>('/auth/me', {
    validateStatus: (status) => status === 200 || status === 401,
  })
  return response.status === 200 ? response.data : null
}