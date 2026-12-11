import { api } from './api'
import type { Audit, Dashboard, KeyAlgorithm, ManagedKey, ProtectedFile, User } from '../types'

export const authApi = {
  register: (payload: { full_name: string; email: string; password: string }) => api.post<User>('/register', payload),
  login: (payload: { email: string; password: string }) => api.post<{ access_token: string; expires_at: string; user: User }>('/login', payload),
  logout: () => api.post('/logout')
}
export const keyApi = {
  list: (query = '') => api.get<ManagedKey[]>('/keys', { params: { query } }),
  create: (payload: { name: string; algorithm: KeyAlgorithm; key_size: number; expires_at?: string; metadata: Record<string, unknown> }) => api.post<ManagedKey>('/keys', payload),
  update: (id: string, payload: Partial<Pick<ManagedKey, 'name' | 'expires_at' | 'metadata'>>) => api.put<ManagedKey>(`/keys/${id}`, payload),
  remove: (id: string) => api.delete(`/keys/${id}`),
  rotate: (id: string) => api.post<ManagedKey>(`/keys/${id}/rotate`),
  revoke: (id: string, reason: string) => api.post<ManagedKey>(`/keys/${id}/revoke`, { reason })
}
export const dashboardApi = () => api.get<Dashboard>('/dashboard')
export const auditApi = () => api.get<Audit[]>('/audit')
export const usersApi = { list: () => api.get<User[]>('/users'), update: (id: string, payload: Partial<User>) => api.put<User>(`/users/${id}`, payload) }
export const protectedFileApi = {
  list: () => api.get<ProtectedFile[]>('/protected-files'),
  encrypt: (input: File | { key: string; file: File }) => { const file = input instanceof File ? input : input.file; const form = new FormData(); form.append('file', file); return api.post<ProtectedFile>('/protected-files', form) },
  decrypt: (id: string) => api.post(`/protected-files/${id}/decrypt`, undefined, { responseType: 'blob' }),
  securityEvent: (id: string) => api.post<ProtectedFile>(`/protected-files/${id}/security-event`),
  remove: (id: string) => api.delete(`/protected-files/${id}`),
}
