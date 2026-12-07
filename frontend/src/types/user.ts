export type UserRole = 'administrator' | 'analyst'

export interface User {
  id: number
  username: string
  role: UserRole
  is_active: boolean
  created_at: string
}